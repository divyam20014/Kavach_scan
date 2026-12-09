"""Ruby on Rails routes joined to controller callbacks in the API inventory."""

from __future__ import annotations

from pathlib import Path

from app.codeguard.api_security import analyze
from app.codeguard.inventory import build_inventory

ROUTES = """Rails.application.routes.draw do
  root to: "home#index"
  get "/health", to: "health#show"
  resources :posts, only: [:index, :show, :destroy]
  namespace :admin do
    resources :users, only: [:index]
  end
  namespace :api do
    get "/open", to: "open#index"
    get "/me", to: "me#show"
  end
  post "/login", to: "sessions#create"
end
"""

FILES = {
    "config/routes.rb": ROUTES,
    "app/controllers/application_controller.rb": (
        "class ApplicationController < ActionController::Base\n"
        "  before_action :authenticate_user!\n"
        "end\n"
    ),
    "app/controllers/health_controller.rb": (
        "class HealthController < ApplicationController\n"
        "  skip_before_action :authenticate_user!\n"
        "  def show\n    render json: {ok: true}\n  end\n"
        "end\n"
    ),
    "app/controllers/sessions_controller.rb": (
        "class SessionsController < ApplicationController\n"
        "  skip_before_action :authenticate_user!, only: [:create]\n"
        "  def create\n    head :ok\n  end\n"
        "end\n"
    ),
    "app/controllers/posts_controller.rb": (
        "class PostsController < ApplicationController\n"
        "  def index\n    render json: Post.all\n  end\n"
        "  def show\n    render json: Post.find(params[:id])\n  end\n"
        "  def destroy\n    Post.find(params[:id]).destroy\n  end\n"
        "end\n"
    ),
    "app/controllers/admin/users_controller.rb": (
        "class Admin::UsersController < ApplicationController\n"
        "  before_action :require_admin\n"
        "  def index\n    render json: User.all\n  end\n"
        "end\n"
    ),
    "app/controllers/api/open_controller.rb": (
        "class Api::OpenController < ActionController::API\n"
        "  def index\n    render json: Item.all\n  end\n"
        "end\n"
    ),
    "app/controllers/api/me_controller.rb": (
        "class Api::MeController < ActionController::API\n"
        "  before_action :authenticate_user!, except: [:nope]\n"
        "  def show\n    render json: current_user\n  end\n"
        "end\n"
    ),
}


def _endpoints(tmp_path: Path, files: dict[str, str]) -> dict[tuple[str, str], object]:
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    eps, _ = analyze(build_inventory(tmp_path).files)
    return {(e.method, e.path): e for e in eps}


def test_rails_routes_are_extracted_with_namespaces_and_resource_actions(tmp_path: Path) -> None:
    eps = _endpoints(tmp_path, FILES)
    assert {("GET", "/posts"), ("GET", "/posts/:id"), ("DELETE", "/posts/:id"), ("GET", "/admin/users"),
            ("GET", "/api/open"), ("GET", "/api/me"), ("POST", "/login"), ("GET", "/health")} <= set(eps)
    assert ("POST", "/posts") not in eps  # `only:` honoured
    assert all(e.framework == "rails" for e in eps.values())  # type: ignore[attr-defined]


def test_rails_application_controller_callback_counts_as_authentication(tmp_path: Path) -> None:
    eps = _endpoints(tmp_path, FILES)
    posts = eps[("GET", "/posts")]
    assert posts.auth == "required" and "authenticate_user!" in posts.auth_evidence  # type: ignore[attr-defined]
    assert eps[("GET", "/api/me")].auth == "required"  # type: ignore[attr-defined]


def test_rails_skip_before_action_marks_public_and_unauthenticated_api_is_flagged(tmp_path: Path) -> None:
    eps = _endpoints(tmp_path, FILES)
    assert eps[("GET", "/health")].auth == "public"  # type: ignore[attr-defined]
    assert eps[("POST", "/login")].auth == "public"  # type: ignore[attr-defined]
    open_ep = eps[("GET", "/api/open")]
    assert open_ep.auth == "none-detected"  # type: ignore[attr-defined]


def test_rails_role_callback_and_id_param_reaching_a_query(tmp_path: Path) -> None:
    eps = _endpoints(tmp_path, FILES)
    assert eps[("GET", "/admin/users")].authz == "role-check"  # type: ignore[attr-defined]
    assert eps[("DELETE", "/posts/:id")].authz == "none-detected"  # type: ignore[attr-defined]


def test_rails_skip_only_applies_to_listed_actions(tmp_path: Path) -> None:
    files = dict(FILES)
    files["config/routes.rb"] = 'Rails.application.routes.draw do\n  get "/a", to: "sessions#create"\n  get "/b", to: "sessions#other"\nend\n'
    files["app/controllers/sessions_controller.rb"] = (
        "class SessionsController < ApplicationController\n"
        "  skip_before_action :authenticate_user!, only: [:create]\n"
        "  def create\n    head :ok\n  end\n  def other\n    head :ok\n  end\nend\n"
    )
    eps = _endpoints(tmp_path, files)
    assert eps[("GET", "/a")].auth == "public"  # type: ignore[attr-defined]
    assert eps[("GET", "/b")].auth == "required"  # type: ignore[attr-defined]


def test_rails_missing_controller_is_reported_not_guessed(tmp_path: Path) -> None:
    eps = _endpoints(tmp_path, {"config/routes.rb": 'Rails.application.routes.draw do\n  get "/ghost", to: "ghost#index"\nend\n'})
    ep = eps[("GET", "/ghost")]
    assert ep.auth == "none-detected"  # type: ignore[attr-defined]
    assert "controller file not found in the uploaded source" in ep.notes  # type: ignore[attr-defined]

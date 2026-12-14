"""API inventory + authn/authz analysis. Vulnerable fixtures must flag; secure twins must not."""

from __future__ import annotations

import textwrap

from app.codeguard.api_security import analyze
from app.codeguard.inventory import EXT_LANG
from app.codeguard.model import SourceFile


def run(**files: str):
    sfs = []
    for name, code in files.items():
        fname = name.replace("__", "/").replace("_dot_", ".")
        sfs.append(SourceFile(fname, EXT_LANG["." + fname.rsplit(".", 1)[1]], textwrap.dedent(code), len(code)))
    return analyze(sfs)


def rules(findings):
    return sorted(f.rule_id for f in findings)


FASTAPI_VULN = """
    from fastapi import FastAPI
    app = FastAPI()
    @app.get("/orders/{order_id}")
    def get_order(order_id: int, db=None):
        return db.query(Order).filter_by(id=order_id).first()
    @app.delete("/users/{user_id}")
    def delete_user(user_id: int, db=None):
        db.delete(User.get(user_id))
    @app.get("/admin/stats")
    def admin_stats():
        return {}
    @app.get("/health")
    def health():
        return "ok"
"""

FASTAPI_SECURE = """
    from fastapi import FastAPI, Depends, HTTPException
    app = FastAPI()
    def get_current_user():
        raise HTTPException(status_code=401)
    def require_admin(user=Depends(get_current_user)):
        if not user.is_admin:
            raise HTTPException(status_code=403)
    @app.get("/orders/{order_id}")
    def get_order(order_id: int, user=Depends(get_current_user), db=None):
        return db.query(Order).filter_by(id=order_id, owner_id=user.id).first()
    @app.get("/admin/stats", dependencies=[Depends(require_admin)])
    def admin_stats():
        return {}
    @app.get("/health")
    def health():
        return "ok"
"""


def test_fastapi_vulnerable_flags_authn_authz_and_skips_public_health() -> None:
    eps, findings = run(app_dot_py=FASTAPI_VULN)
    ids = rules(findings)
    assert "CG-AUTHN-001" in ids and "CG-AUTHZ-002" in ids and "CG-AUTHZ-001" in ids
    health = next(e for e in eps if e.path == "/health")
    assert health.auth == "public"
    assert not any(f.extra.get("route") == "/health" for f in findings)
    assert all(f.confidence == "potential" for f in findings)  # evidence-limited, never overstated


def test_fastapi_secure_twin_is_silent() -> None:
    eps, findings = run(app_dot_py=FASTAPI_SECURE)
    assert findings == [], [(f.rule_id, f.message) for f in findings]
    by = {e.path: e for e in eps}
    assert by["/orders/{order_id}"].auth == "required" and by["/orders/{order_id}"].authz == "ownership-check"
    assert by["/admin/stats"].authz == "role-check"


def test_fastapi_router_and_app_level_dependencies_are_inherited() -> None:
    code = """
        from fastapi import FastAPI, APIRouter, Depends
        def get_current_user(): ...
        router = APIRouter(prefix="/items", dependencies=[Depends(get_current_user)])
        @router.post("/")
        def create_item(payload: dict):
            return payload
        app = FastAPI()
        app.include_router(router)
    """
    eps, findings = run(app_dot_py=code)
    assert eps[0].auth == "required" and "router" in eps[0].auth_evidence
    assert [f for f in findings if f.rule_id == "CG-AUTHN-001"] == []


def test_global_app_dependency_covers_all_routes() -> None:
    code = """
        from fastapi import FastAPI, Depends
        def get_current_user(): ...
        app = FastAPI(dependencies=[Depends(get_current_user)])
        @app.post("/things")
        def create(x: dict): ...
    """
    eps, findings = run(app_dot_py=code)
    assert eps[0].auth == "required" and findings == []


FLASK_VULN = """
    from flask import Flask, request
    app = Flask(__name__)
    @app.route("/invoice/<invoice_id>", methods=["GET"])
    def invoice(invoice_id):
        return Invoice.query.get(invoice_id).to_json()
    @app.route("/account/delete", methods=["POST"])
    def delete_account():
        return "x"
"""
FLASK_SECURE = """
    from flask import Flask, abort
    from flask_login import login_required, current_user
    app = Flask(__name__)
    @app.route("/invoice/<invoice_id>")
    @login_required
    def invoice(invoice_id):
        inv = Invoice.query.filter_by(id=invoice_id, user_id=current_user.id).first_or_404()
        return inv.to_json()
"""


def test_flask_idor_and_secure_twin() -> None:
    _, findings = run(app_dot_py=FLASK_VULN)
    assert {"CG-AUTHN-001", "CG-AUTHZ-002"} <= set(rules(findings))
    _, secure = run(app_dot_py=FLASK_SECURE)
    assert secure == []


def test_flask_before_request_hook_counts_as_authentication() -> None:
    code = """
        from flask import Flask, request, abort
        app = Flask(__name__)
        @app.before_request
        def check():
            if not request.headers.get("Authorization"):
                abort(401)
        @app.route("/thing", methods=["POST"])
        def thing():
            return "x"
    """
    eps, findings = run(app_dot_py=code)
    assert eps[0].auth == "required" and findings == []


EXPRESS_VULN = """
    const express = require('express');
    const router = express.Router();
    router.get('/users/:id', async (req, res) => {
      const u = await User.findById(req.params.id);
      res.json(u);
    });
    router.delete('/users/:id', async (req, res) => {
      await User.deleteOne({ _id: req.params.id });
      res.sendStatus(204);
    });
"""
EXPRESS_SECURE = """
    const express = require('express');
    const router = express.Router();
    router.get('/users/:id', authenticate, async (req, res) => {
      const u = await User.findOne({ _id: req.params.id, ownerId: req.user.id });
      res.json(u);
    });
"""


def test_express_vulnerable_and_secure() -> None:
    eps, findings = run(routes__users_dot_js=EXPRESS_VULN)
    assert {"CG-AUTHN-001", "CG-AUTHZ-002"} <= set(rules(findings))
    assert {e.method for e in eps} == {"GET", "DELETE"}
    _, secure = run(routes__users_dot_js=EXPRESS_SECURE)
    assert secure == []


def test_express_global_auth_middleware_inherited() -> None:
    app = "const app = require('express')();\napp.use(authenticate);\napp.use('/x', require('./x'));\n"
    routes = "const router = require('express').Router();\nrouter.post('/things', async (req, res) => { res.json({}); });\n"
    _, findings = run(app_dot_js=app, routes__x_dot_js=routes)
    assert [f for f in findings if f.rule_id == "CG-AUTHN-001"] == []


SPRING_VULN = """
    @RestController
    @RequestMapping("/api")
    public class AccountController {
        @DeleteMapping("/accounts/{id}")
        public void delete(@PathVariable Long id) {
            repo.deleteById(id);
        }
        @GetMapping("/admin/report")
        public String report() { return "x"; }
    }
"""
SPRING_SECURE = """
    @RestController
    @RequestMapping("/api")
    public class AccountController {
        @PreAuthorize("hasRole('ADMIN')")
        @GetMapping("/admin/report")
        public String report() { return "x"; }
        @PreAuthorize("#id == principal.id")
        @GetMapping("/accounts/{id}")
        public Account get(@PathVariable Long id) { return repo.findById(id); }
    }
"""


def test_spring_vulnerable_and_secure() -> None:
    _, findings = run(AccountController_dot_java=SPRING_VULN)
    assert {"CG-AUTHN-001", "CG-AUTHZ-001"} <= set(rules(findings))
    _, secure = run(AccountController_dot_java=SPRING_SECURE)
    assert secure == [], [(f.rule_id, f.message) for f in secure]


def test_spring_security_filter_chain_global_policy_and_permitall() -> None:
    cfg = """
        class SecurityConfig {
            SecurityFilterChain chain(HttpSecurity http) {
                http.authorizeHttpRequests(a -> a.requestMatchers("/api/public/**").permitAll().anyRequest().authenticated());
            }
        }
    """
    ctl = """
        @RestController
        @RequestMapping("/api")
        class C {
            @PostMapping("/orders")
            public void create() {}
            @PostMapping("/public/feedback")
            public void feedback() {}
        }
    """
    eps, findings = run(SecurityConfig_dot_java=cfg, C_dot_java=ctl)
    by = {e.path: e for e in eps}
    assert by["/api/orders"].auth == "required" and by["/api/public/feedback"].auth == "public"
    assert [f for f in findings if f.rule_id == "CG-AUTHN-001"] == []


ASPNET_VULN = """
    [ApiController]
    [Route("api/[controller]")]
    public class OrdersController : ControllerBase {
        [HttpGet("{id}")]
        public IActionResult Get(int id) {
            var o = _db.Orders.Find(id);
            return Ok(o);
        }
    }
"""
ASPNET_SECURE = """
    [ApiController]
    [Authorize]
    [Route("api/[controller]")]
    public class OrdersController : ControllerBase {
        [HttpGet("{id}")]
        public IActionResult Get(int id) {
            var o = _db.Orders.FirstOrDefault(x => x.Id == id && x.OwnerId == User.FindFirst("sub").Value);
            return Ok(o);
        }
    }
"""


def test_aspnet_vulnerable_and_secure() -> None:
    _, findings = run(OrdersController_dot_cs=ASPNET_VULN)
    assert "CG-AUTHZ-002" in rules(findings)
    _, secure = run(OrdersController_dot_cs=ASPNET_SECURE)
    assert secure == []


def test_aspnet_allow_anonymous_respected() -> None:
    code = """
        [ApiController]
        [Authorize]
        public class AuthController : ControllerBase {
            [AllowAnonymous]
            [HttpPost("login")]
            public IActionResult Login() { return Ok(); }
        }
    """
    eps, findings = run(AuthController_dot_cs=code)
    assert eps[0].auth == "public" and findings == []


LARAVEL_ROUTES = """
    <?php
    Route::post('/orders', [OrderController::class, 'store']);
    Route::middleware('auth')->group(function () {
        Route::get('/profile', [ProfileController::class, 'show']);
    });
"""


def test_laravel_route_group_middleware() -> None:
    eps, findings = run(routes__web_dot_php=LARAVEL_ROUTES)
    by = {e.path: e for e in eps}
    assert by["/orders"].auth == "none-detected" and by["/profile"].auth == "required"
    assert [f.extra["route"] for f in findings if f.rule_id == "CG-AUTHN-001"] == ["/orders"]


LARAVEL_OLD_STYLE = """
    <?php
    Route::get('/companies', 'CompanyController@index');
    Route::get('/api/jobs', Api\\ListJobs::class);
    Route::post('/messages', 'MessageController@store');
"""


def test_laravel_string_and_invokable_handlers() -> None:
    eps, _ = run(routes__web_dot_php=LARAVEL_OLD_STYLE)
    by = {e.path: e.handler for e in eps}
    assert by["/companies"] == "CompanyController@index"
    assert by["/messages"] == "MessageController@store"
    assert by["/api/jobs"] != "MessageController@store"


DJ_ROOT = """
from django.urls import path, include
urlpatterns = [
    path("api/auth/", include("accounts.urls")),
    path("api/banking/", include("banking.urls")),
]
"""
DJ_ACCOUNTS_URLS = """
from django.urls import path
from rest_framework import routers
from .views import RegisterView, MeView, UserViewSet
router = routers.DefaultRouter()
router.register(r'users', UserViewSet)
urlpatterns = [
    path("register/", RegisterView.as_view(), name="register"),
    path("me/", csrf_exempt(MeView.as_view())),
]
urlpatterns += router.urls
"""
DJ_ACCOUNTS_VIEWS = """
from rest_framework import generics, viewsets
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.views import APIView
class RegisterView(generics.CreateAPIView):
    permission_classes = [AllowAny]
    serializer_class = RegisterSerializer
class MeView(APIView):
    permission_classes = [IsAuthenticated]
    def get(self, request):
        return Response({})
class UserViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated]
    queryset = User.objects.all()
    def perform_create(self, serializer):
        serializer.save()
"""
DJ_BANKING_URLS = """
from django.urls import path
from .views import AccountView
urlpatterns = [path("accounts/<int:account_id>/", AccountView.as_view())]
"""
DJ_BANKING_VIEWS = """
from rest_framework.views import APIView
class AccountView(APIView):
    def get(self, request, account_id):
        return Response({})
"""


def test_django_drf_routes_follow_includes_routers_and_generics() -> None:
    eps, _ = run(config__urls_dot_py=DJ_ROOT, accounts__urls_dot_py=DJ_ACCOUNTS_URLS, accounts__views_dot_py=DJ_ACCOUNTS_VIEWS,
                 banking__urls_dot_py=DJ_BANKING_URLS, banking__views_dot_py=DJ_BANKING_VIEWS)
    got = {(e.method, e.path): e for e in eps}
    assert got[("POST", "/api/auth/register")].auth == "public"
    assert got[("GET", "/api/auth/me")].auth == "required"
    assert ("GET", "/api/auth/users") in got and ("DELETE", "/api/auth/users/{pk}") in got
    assert got[("POST", "/api/auth/users")].handler == "UserViewSet.perform_create"
    assert ("GET", "/api/banking/accounts/{account_id}") in got


def test_python2_source_is_parsed() -> None:
    from app.codeguard.pyparse import parse_python

    tree = parse_python("import os\ndef f(x):\n    print 'a', x\n    try:\n        pass\n    except OSError, e:\n        raise ValueError, 'bad'\n    return 0755\n")
    assert tree.body[1].lineno == 2  # type: ignore[attr-defined]


NEST_VULN = """
    import { Controller, Get, Param } from '@nestjs/common';
    @Controller('documents')
    export class DocumentsController {
      @Get(':id')
      findOne(@Param('id') id: string) {
        return this.repo.findOne(id);
      }
    }
"""
NEST_SECURE = """
    import { Controller, Get, Param, UseGuards, Req } from '@nestjs/common';
    @UseGuards(JwtAuthGuard)
    @Controller('documents')
    export class DocumentsController {
      @Get(':id')
      findOne(@Param('id') id: string, @Req() req) {
        return this.repo.findOne({ id, ownerId: req.user.id });
      }
    }
"""


def test_nest_guard_and_ownership() -> None:
    _, findings = run(documents_dot_ts=NEST_VULN)
    assert "CG-AUTHZ-002" in rules(findings)
    _, secure = run(documents_dot_ts=NEST_SECURE)
    assert secure == []


def test_inventory_records_uploads_and_outbound_calls() -> None:
    code = """
        from fastapi import FastAPI, UploadFile, Depends
        import requests
        def get_current_user(): ...
        app = FastAPI()
        @app.post("/avatar")
        def avatar(file: UploadFile, user=Depends(get_current_user)):
            requests.post("https://img.example/api", data=file.file.read())
    """
    eps, _ = run(app_dot_py=code)
    assert "file-upload" in eps[0].notes and "outbound-http" in eps[0].notes


EXPRESS_SCOPED = """
    import * as security from './lib/insecurity'
    import dataErasure from './routes/dataErasure'
    const app = express()
    app.use(helmet.frameguard())
    app.use(securityTxt({ contact: 'mailto:sec@example.com' }))
    app.use(security.updateAuthenticatedUsers())
    app.use('/rest/basket', security.isAuthorized())
    app.use('/dataerasure', dataErasure)
    app.get('/rest/basket/:id', retrieveBasket())
    app.get('/rest/products/search', searchProducts())
    // app.put('/api/Products/:id', security.isAuthorized())
"""
ERASURE = """
    const router = express.Router()
    router.get('/', async (req, res) => { res.render('page') })
"""


def _by_path(endpoints):
    return {f"{e.method} {e.path}": e for e in endpoints}


def test_express_path_scoped_auth_protects_only_its_prefix() -> None:
    """`app.use('/rest/basket', auth)` covers /rest/basket/... only; helmet.frameguard, securityTxt and a middleware that
    only records identity (updateAuthenticatedUsers) are not authentication for the whole app."""
    eps, _ = run(server_dot_ts=EXPRESS_SCOPED, routes__dataErasure_dot_ts=ERASURE)
    by = _by_path(eps)
    assert by["GET /rest/basket/:id"].auth == "required"
    assert by["GET /rest/products/search"].auth == "none-detected", by["GET /rest/products/search"].auth_evidence
    assert by["GET /dataerasure"].auth == "none-detected", by["GET /dataerasure"].auth_evidence


def test_express_router_mount_prefix_and_commented_routes() -> None:
    eps, _ = run(server_dot_ts=EXPRESS_SCOPED, routes__dataErasure_dot_ts=ERASURE)
    by = _by_path(eps)
    assert "GET /dataerasure" in by and "GET /" not in by, sorted(by)
    assert "PUT /api/Products/:id" not in by


def test_express_router_level_use_with_path_scopes_auth() -> None:
    routes = """
        const router = express.Router()
        router.use('/admin', requireAuth)
        router.get('/admin/users', (req, res) => res.json([]))
        router.get('/public/info', (req, res) => res.json({}))
    """
    eps, _ = run(routes_dot_js=routes)
    by = _by_path(eps)
    assert by["GET /admin/users"].auth == "required"
    assert by["GET /public/info"].auth != "required"


HANDLER_AUTH_SERVER = """
    const app = express()
    app.post('/avatar', uploadToMemory.single('file'), utils.asyncHandler(avatarUpload()))
    app.post('/notes', notesHandler)
    app.get('/mine', (req, res) => {
      const t = req.cookies.token
      if (!t) { return res.status(401).end() }
      res.send('ok')
    })
    app.get('/peek', peek())
    app.get('/soft', soft())
    app.get('/free', free())
"""
HANDLER_AUTH_ROUTES = """
    export function avatarUpload () {
      return async (req, res, next) => {
        const user = security.authenticatedUsers.get(req.cookies.token)
        if (user) {
          save(user)
        } else {
          next(new Error('Blocked illegal activity'))
          return
        }
        res.redirect('/profile')
      }
    }
    export function notesHandler (req, res) {
      const auth = req.headers.authorization
      const session = verify(auth)
      if (!session) return res.status(401).send('no')
      res.json(list(session))
    }
    export function peek () {
      return (req, res) => {
        const user = lookup(req.cookies.token)
        if (user) { audit(user) }
        res.json(everything())
      }
    }
    export function soft () {
      return (req, res) => {
        const user = lookup(req.cookies.token)
        if (user) { log(user) } else { log('anonymous') }
        res.json(everything())
      }
    }
    export function free () {
      return (req, res) => { res.json(everything()) }
    }
"""


def test_express_handler_that_rejects_a_missing_session_counts_as_authentication() -> None:
    """The check lives in the handler (or the factory it is registered through), not in a middleware. Reading the
    credential without rejecting when it is missing is not authentication."""
    eps, _ = run(server_dot_ts=HANDLER_AUTH_SERVER, routes__handlers_dot_ts=HANDLER_AUTH_ROUTES)
    by = _by_path(eps)
    for route in ("POST /avatar", "POST /notes", "GET /mine"):
        assert by[route].auth == "required", (route, by[route].auth_evidence)
        assert "rejects the request" in by[route].auth_evidence
    for route in ("GET /peek", "GET /soft", "GET /free"):
        assert by[route].auth == "none-detected", (route, by[route].auth_evidence)


DJANGO_URLS = """
    from django.conf.urls import include, url
    urlpatterns = [url(r'^app/', include('proj.app_urls'))]
"""
DJANGO_APP_URLS = """
    from django.conf.urls import url
    from proj import views
    urlpatterns = [
        url(r'^(?P<project_id>\\d+)/edit/$', views.edit),
        url(r'^list/$', views.listing),
        url(r'^guarded/$', views.guarded),
        url(r'^early/$', views.early),
        url(r'^flag/$', views.flag),
    ]
"""
DJANGO_VIEWS = """
    def edit(request, project_id):
        return render(request, 'x.html')
    def listing(request):
        return render(request, 'y.html')
    def guarded(request):
        user = request.user
        if user.is_authenticated():
            return render(request, 'z.html')
        return redirect('/login/')
    def early(request):
        if not request.user.is_authenticated:
            return HttpResponse(status=401)
        return render(request, 'w.html')
    def flag(request):
        logged_in = True
        if not request.user.is_authenticated():
            logged_in = False
        return render(request, 'v.html', {'logged_in': logged_in})
"""


def test_django_route_templates_and_in_view_authentication() -> None:
    eps, _ = run(proj__urls_dot_py=DJANGO_URLS, proj__app_urls_dot_py=DJANGO_APP_URLS, proj__views_dot_py=DJANGO_VIEWS)
    by = {e.path: e for e in eps}
    assert "/app/{project_id}/edit/" in by or "/app/{project_id}/edit" in by, sorted(by)
    for path in ("/app/guarded/", "/app/early/"):
        e = by.get(path) or by.get(path.rstrip("/"))
        assert e is not None and e.auth == "required", (path, sorted(by))
    for path in ("/app/list/", "/app/flag/"):
        e = by.get(path) or by.get(path.rstrip("/"))
        assert e is not None and e.auth == "none-detected", (path, e and e.auth_evidence)


ASPNET_MVC = """
    namespace Demo.Controllers
    {
        public class CommentsController : Controller
        {
            public IActionResult Index() { return View(); }

            [HttpGet]
            public IActionResult Show(string query) { return View(); }

            [HttpPost]
            public IActionResult Show(CommentViewModel c) { return RedirectToAction("Show"); }

            [NonAction]
            public IActionResult Helper() { return View(); }
        }
        public class HomeController : Controller
        {
            public IActionResult Index() { return View(); }
        }
    }
"""


def test_aspnet_conventional_mvc_routes_and_implicit_actions() -> None:
    eps, _ = run(CommentsController_dot_cs=ASPNET_MVC)
    got = sorted((e.method, e.path) for e in eps)
    assert got == [("ANY", "/"), ("ANY", "/comments"), ("GET", "/comments/show"), ("POST", "/comments/show")], got


def test_aspnet_attribute_route_variants_and_several_classes_per_file() -> None:
    code = """
        [ApiController]
        [Route("/[controller]")]
        public class UsersController : ControllerBase {
            [HttpGet("", Name = "GetUserByName")]
            public ActionResult<User> Get(string name) { return Ok(); }
            [HttpGet("search", Name = "Search")]
            public ActionResult<string> Search(string name) { return Ok(); }
            [HttpPost(Name = "CreateUser")]
            public ActionResult<User> Post(User user) { return Ok(); }
            [HttpDelete("/admin/{id}")]
            [Authorize]
            public IActionResult Remove(int id) { return Ok(); }
        }
        [ApiController]
        [Route("/.env")]
        public class EnvController : ControllerBase {
            [HttpGet(Name = "GetEnv")]
            public ActionResult<string> Get() { return "x"; }
        }
    """
    eps, _ = run(UsersController_dot_cs=code)
    got = sorted((e.method, e.path, e.auth) for e in eps)
    assert got == [("DELETE", "/admin/{id}", "required"), ("GET", "/.env", "none-detected"), ("GET", "/users", "none-detected"),
                   ("GET", "/users/search", "none-detected"), ("POST", "/users", "none-detected")], got


def test_razor_html_raw_is_reported_in_views_but_not_the_escaped_literal() -> None:
    view = "<b>@Html.Raw(item.Username)</b>\n<pre>@@Html.Raw(item.Text)</pre>\n<i>@item.Text</i>\n"
    from app.codeguard.rules import scan_snippet

    findings = scan_snippet("Views/Home/Index.cshtml", view)
    assert [(f.rule_id, f.line) for f in findings] == [("CG-SAST-012", 1)]


RAILS_ROUTES = """
Rails.application.routes.draw do
  get "forgot" => "resets#forgot"
  resources :users do
    get "account_settings"
    resources :messages
    resources :pay do
      collection do
        post "update_info"
      end
      member do
        get "receipt"
      end
    end
  end
  root to: "sessions#new"
end
"""
RAILS_USERS = """
class UsersController < ApplicationController
  def show
  end
  def account_settings
  end
end
"""
RAILS_MESSAGES = "class MessagesController < ApplicationController\n  def index\n  end\nend\n"
RAILS_PAY = "class PayController < ApplicationController\n  def update_info\n  end\n  def receipt\n  end\nend\n"
RAILS_APP = "class ApplicationController < ActionController::Base\n  before_action :authenticated\nend\n"
RAILS_SESS = "class SessionsController < ApplicationController\n  skip_before_action :authenticated\n  def new\n  end\nend\n"
RAILS_RESETS = "class ResetsController < ApplicationController\n  skip_before_action :authenticated\nend\n"


def test_rails_nested_collection_member_routes_root_and_undefined_actions() -> None:
    eps, _ = run(config__routes_dot_rb=RAILS_ROUTES, app__controllers__users_controller_dot_rb=RAILS_USERS,
                 app__controllers__messages_controller_dot_rb=RAILS_MESSAGES, app__controllers__pay_controller_dot_rb=RAILS_PAY,
                 app__controllers__application_controller_dot_rb=RAILS_APP, app__controllers__sessions_controller_dot_rb=RAILS_SESS,
                 app__controllers__resets_controller_dot_rb=RAILS_RESETS)
    got = sorted((e.method, e.path) for e in eps)
    # `resources` lists seven actions, but only those the controller defines are routed; an explicit route is kept
    assert got == [("GET", "/"), ("GET", "/forgot"), ("GET", "/users/:id"), ("GET", "/users/:user_id/account_settings"),
                   ("GET", "/users/:user_id/messages"), ("GET", "/users/:user_id/pay/:id/receipt"),
                   ("POST", "/users/:user_id/pay/update_info")], got


NEST_GUARD_BELOW = """
    import { Controller, Get, Put, UseGuards } from '@nestjs/common';
    @Controller('users')
    export class UsersController {
      @Get(':id')
      @ApiOperation({
        summary: 'one',
      })
      @UseGuards(AuthGuard)
      async one(id: string) { return 1; }

      @Get()
      @ApiOperation({ summary: 'all' })
      async all() { return 1; }
    }
"""


def test_nest_guard_declared_below_the_verb_decorator_counts() -> None:
    eps, _ = run(users_dot_controller_dot_ts=NEST_GUARD_BELOW)
    auth = {e.path: e.auth for e in eps}
    assert auth["/users/:id"] != "none-detected"
    assert auth["/users"] == "none-detected"


def test_nest_global_app_guard_covers_every_route() -> None:
    eps, findings = run(
        app_dot_module_dot_ts="import { APP_GUARD } from '@nestjs/core';\n@Module({ providers: [{ provide: APP_GUARD, useClass: AuthGuard }] })\nexport class AppModule {}\n",
        users_dot_controller_dot_ts=NEST_GUARD_BELOW)
    assert all(e.auth != "none-detected" for e in eps)
    assert "CG-AUTHN-001" not in rules(findings)


def test_nest_dto_with_privileged_property_is_flagged_unless_excluded() -> None:
    from app.codeguard import nestdto

    dto = """
        import { Exclude } from 'class-transformer';
        export class BaseDto {
          role?: string;
        }
        export class UpdateUserDto extends BaseDto {
          @IsOptional()
          email?: string;
          @IsOptional()
          isAdmin?: boolean;
          @Exclude()
          balance?: number;
        }
        export class ChatMessage {
          role: string;
        }
    """
    ctl = """
        import { Controller, Put, Post } from '@nestjs/common';
        @Controller('users')
        export class UsersController {
          @Put(':id')
          @ApiOperation({ summary: 'x' })
          async update(@Param('id') id: string, @Body() dto: UpdateUserDto) { return 1; }
          @Post('chat')
          async chat(@Body() m: ChatMessage) { return 1; }
        }
    """
    eps, _ = run(users_dot_controller_dot_ts=ctl)
    files = [SourceFile("user.dto.ts", "typescript", textwrap.dedent(dto), 1),
             SourceFile("users.controller.ts", "typescript", textwrap.dedent(ctl), 1)]
    found = {f.extra["field"] for f in nestdto.analyze(files, eps)}
    assert found == {"isAdmin", "role"}, found


FASTAPI_PERMISSION_CTX = """
    from fastapi import APIRouter, Depends
    router = APIRouter()
    def require_permission(name):
        def dep():
            raise HTTPException(status_code=403)
        return dep
    def require_platform_admin():
        raise HTTPException(status_code=403)
    @router.delete("/rules/{rule_id}")
    def delete_rule(rule_id: int, ctx=Depends(require_permission("rule.manage")), db=None):
        service.delete_rule(db, ctx.tenant_id, rule_id)
    @router.get("/platform/cases/{case_id}")
    def admin_get_case(case_id: int, admin=Depends(require_platform_admin), db=None):
        return db.query(Case).get(case_id)
"""


def test_permission_dependency_and_tenant_scoped_ctx_are_not_idor_or_bfla() -> None:
    _, findings = run(app_dot_py=FASTAPI_PERMISSION_CTX)
    ids = rules(findings)
    assert "CG-AUTHZ-002" not in ids
    assert "CG-AUTHZ-001" not in ids


FASTAPI_ALIAS_CTX = """
    from fastapi import APIRouter, Depends
    router = APIRouter()
    _Ctx = Depends(require_permission("dash.view"))
    @router.get("/dashboards/{dashboard_id}")
    def get_dashboard(dashboard_id: int, ctx=_Ctx, db=None):
        return svc.get_dashboard(db, ctx, dashboard_id)
"""


def test_module_level_depends_alias_with_principal_passed_on_is_not_idor() -> None:
    _, findings = run(app_dot_py=FASTAPI_ALIAS_CTX)
    assert "CG-AUTHZ-002" not in rules(findings)

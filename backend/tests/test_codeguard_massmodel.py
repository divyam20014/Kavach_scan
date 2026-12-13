"""Model-aware mass assignment: which attributes of the bound model a request can really set."""

from __future__ import annotations

from pathlib import Path

from app.codeguard import massmodel
from app.codeguard.inventory import build_inventory
from app.codeguard.taint_lexical import analyze as lex_analyze


def _files(root: Path, files: dict[str, str]):  # type: ignore[no-untyped-def]
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return build_inventory(root).files


def _fields(findings):  # type: ignore[no-untyped-def]
    return sorted((f.extra["model"], f.extra["field"]) for f in findings)


def test_rails_permit_list_with_admin_is_reported_and_plain_lists_are_not(tmp_path: Path) -> None:
    files = _files(tmp_path, {
        "app/controllers/users_controller.rb": "class UsersController\n  def p\n    params.require(:user).permit(:email, :admin, :name)\n  end\n"
                                               "  def q\n    params.require(:post).permit(:title, :body)\n  end\nend\n"})
    assert _fields(massmodel.analyze(files)) == [("User", "admin")]


def test_laravel_fillable_with_a_privileged_attribute_and_guarded_open_model(tmp_path: Path) -> None:
    files = _files(tmp_path, {
        "app/User.php": "<?php\nclass User extends Authenticatable\n{\n    protected $fillable = [\n        'name', 'email',\n        'is_admin',\n    ];\n}\n",
        "app/Post.php": "<?php\nclass Post extends Model\n{\n    protected $fillable = ['title', 'body'];\n}\n",
        "app/Order.php": "<?php\nclass Order extends Model\n{\n    protected $guarded = [];\n}\n",
        "database/migrations/create_orders.php": "<?php\nSchema::create('orders', function ($table) {\n    $table->string('title');\n    $table->integer('balance');\n});\n",
    })
    got = _fields(massmodel.analyze(files))
    assert ("User", "is_admin") in got and ("Order", "balance") in got
    assert not [g for g in got if g[0] == "Post"]


JAVA_BODY = """
@RestController
class Ctl {
  @PutMapping("/users/{id}")
  public void update(@PathVariable long id, @RequestBody Profile profile) {
    repo.save(profile);
  }
}
"""
JAVA_ENTITY = """
class Profile {
  private String name;
  private boolean isAdmin;
  @JsonIgnore private String role;
}
"""


def test_java_entity_with_an_unprotected_privileged_field_bound_from_the_body(tmp_path: Path) -> None:
    files = _files(tmp_path, {"Ctl.java": JAVA_BODY, "Profile.java": JAVA_ENTITY})
    assert _fields(massmodel.analyze(files)) == [("Profile", "isAdmin")]  # `role` is @JsonIgnore


def test_existing_mass_assignment_finding_is_graded_by_the_bound_model(tmp_path: Path) -> None:
    files = _files(tmp_path, {"Ctl.java": JAVA_BODY, "Profile.java": JAVA_ENTITY,
                              "Note.java": "class Note {\n  private String text;\n  private String author;\n}\n",
                              "NoteCtl.java": "@RestController\nclass NoteCtl {\n  @PostMapping(\"/n\")\n"
                                              "  public void add(@RequestBody Note note) {\n    noteRepo.save(note);\n  }\n}\n"})
    found = [f for f in lex_analyze(files) if f.extra["vuln_class"] == "mass_assignment"]
    refined = {f.path: f for f in massmodel.refine(found, files)}
    assert refined["Ctl.java"].severity == "high" and "isAdmin" in refined["Ctl.java"].message
    assert refined["NoteCtl.java"].severity == "low" and "no privileged attribute" in refined["NoteCtl.java"].message


def test_mongoose_model_without_privileged_fields_is_downgraded_and_with_role_is_not(tmp_path: Path) -> None:
    files = _files(tmp_path, {
        "models/a.js": "const s = new mongoose.Schema({\n  name: { type: String },\n  email: String,\n});\nmodule.exports = mongoose.model('Account', s);\n",
        "models/u.js": "const s = new mongoose.Schema({\n  name: String,\n  role: { type: String, default: 'user' },\n});\nmodule.exports = mongoose.model('Member', s);\n",
        "routes.js": "router.post('/a', async (req, res) => {\n  const a = new Account(req.body);\n  await a.save();\n});\n"
                     "router.post('/m', async (req, res) => {\n  const m = new Member(req.body);\n  await m.save();\n});\n"})
    found = [f for f in lex_analyze(files) if f.extra["vuln_class"] == "mass_assignment"]
    sev = {f.code.split("new ")[1].split("(")[0]: f.severity for f in massmodel.refine(found, files)}
    assert sev == {"Account": "low", "Member": "high"}

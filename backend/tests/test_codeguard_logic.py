"""Business-logic engine (CG-BL-*): each rule has a flagged and a clean twin, the twins differ only in the control the rule looks
for, and routes come from the real API inventory so route-to-handler joining is exercised as it is in a scan."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from app.codeguard import api_security, engine, logic
from app.codeguard.model import SourceFile
from app.models.common import ScanState
from app.storage.repository import StorageRepository
from tests.test_codeguard_job import make_project_for, run_job

LANG = {".py": "python", ".js": "javascript", ".ts": "typescript", ".java": "java", ".php": "php", ".go": "go"}


def scan(path: str, text: str, *, rate_limit_rule: bool = False) -> logic.LogicResult:
    """Fixtures have no rate limiter, so CG-BL-007 fires on every business route; it is dropped unless the test is about it."""
    head = FLASK if text.startswith(FLASK) else ""
    text = head + textwrap.dedent(text[len(head):]).lstrip("\n")
    files = [SourceFile(path, LANG[Path(path).suffix], text, len(text))]
    endpoints, _ = api_security.analyze(files)
    res = logic.analyze(files, endpoints)
    if not rate_limit_rule:
        res.findings = [f for f in res.findings if f.rule_id != "CG-BL-007"]
    return res


def hits(res: logic.LogicResult, rule: str | None = None) -> list[tuple[str, str]]:
    return sorted((f.rule_id, f.extra.get("function", "")) for f in res.findings if rule is None or f.rule_id == rule)


FLASK = "from flask import Flask, request\napp = Flask(__name__)\n\n"


# ------------------------------------------------------------------------------------------ CG-BL-001 client price

def test_client_total_written_to_an_order_is_flagged_but_a_server_price_is_not() -> None:
    res = scan("shop.py", FLASK + '''
        @app.route("/checkout", methods=["POST"])
        def checkout():
            data = request.get_json()
            order = Order(user_id=current_user.id, total=data["total"])
            db.session.add(order)

        @app.route("/checkout2", methods=["POST"])
        def checkout_server():
            data = request.get_json()
            product = Product.query.get(data["product_id"])
            qty = int(data["quantity"])
            if qty < 1:
                abort(400)
            order = Order(total=product.price * qty)
            db.session.add(order)
    ''')
    assert hits(res, "CG-BL-001") == [("CG-BL-001", "checkout")]
    f = next(f for f in res.findings if f.rule_id == "CG-BL-001")
    assert f.confidence == "potential" and f.severity == "high" and f.extra["param"] == "total"
    assert [s.kind for s in f.trace] == ["source", "sink"] and f.trace[0].line < f.trace[1].line


def test_lookup_by_request_id_is_server_data_not_a_client_price() -> None:
    res = scan("shop.py", FLASK + '''
        @app.route("/cart/add", methods=["POST"])
        def add_to_cart():
            product = Product.query.get(request.json["id"])
            item = CartItem(product=product, unit_price=product.price)
            db.session.add(item)
    ''')
    assert not hits(res, "CG-BL-001")


def test_client_price_compared_with_the_server_price_is_not_flagged() -> None:
    res = scan("shop.py", FLASK + '''
        @app.route("/checkout", methods=["POST"])
        def checkout():
            data = request.get_json()
            if data["total"] != compute_total(data["items"]):
                abort(400)
            order = Order(total=data["total"])
    ''')
    assert not hits(res, "CG-BL-001")


def test_client_chosen_amount_outside_an_order_flow_is_not_a_price() -> None:
    res = scan("donate.py", FLASK + '''
        @app.route("/donate", methods=["POST"])
        def donate():
            amount = request.json["amount"]
            if amount <= 0:
                abort(400)
            stripe.PaymentIntent.create(amount=amount, currency="usd")
    ''')
    assert not hits(res, "CG-BL-001")


def test_client_price_in_javascript_java_and_php() -> None:
    js = scan("routes/shop.js", '''
        const app = require("express")();
        app.post("/checkout", async (req, res) => {
          const { items, total } = req.body;
          const order = await Order.create({
            user: req.user.id,
            total: total,
          });
          res.json(order);
        });
    ''')
    assert [f.rule_id for f in js.findings if f.rule_id == "CG-BL-001"] == ["CG-BL-001"]
    java = scan("OrderController.java", '''
        @RestController
        public class OrderController {
            @PostMapping("/orders")
            public Order create(@RequestBody OrderRequest req) {
                Order order = new Order();
                order.setTotal(req.getTotal());
                return repo.save(order);
            }
        }
    ''')
    assert hits(java, "CG-BL-001") == [("CG-BL-001", "OrderController.create")]
    php = scan("CheckoutController.php", '''
        <?php
        class CheckoutController extends Controller {
            public function store(Request $request) {
                $order = Order::create([
                    'user_id' => auth()->id(),
                    'total' => $request->input('total'),
                ]);
            }
        }
        Route::post('/checkout', [CheckoutController::class, 'store']);
    ''')
    assert [f.rule_id for f in php.findings if f.rule_id == "CG-BL-001"] == ["CG-BL-001"]


# ------------------------------------------------------------------------------------------ CG-BL-002 minimum check

def test_quantity_without_minimum_check_is_flagged_and_each_kind_of_check_clears_it() -> None:
    flagged = scan("cart.py", FLASK + '''
        @app.route("/cart/add", methods=["POST"])
        def add_to_cart():
            qty = request.json["quantity"]
            product = Product.query.get(request.json["id"])
            item = CartItem(product=product, quantity=qty, line_total=product.price * qty)
    ''')
    assert hits(flagged, "CG-BL-002") == [("CG-BL-002", "add_to_cart")]
    inline = flagged_text = '''
        @app.route("/cart/add", methods=["POST"])
        def add_to_cart():
            qty = request.json["quantity"]
            {check}
            product = Product.query.get(request.json["id"])
            item = CartItem(product=product, quantity=qty, line_total=product.price * qty)
    '''
    for check in ("if qty < 1: abort(400)", "if qty <= 0: abort(400)", "qty = max(1, qty)"):
        assert not hits(scan("cart.py", FLASK + flagged_text.replace("{check}", check)), "CG-BL-002"), check
    model = '''
        class AddItem(BaseModel):
            quantity: int = Field(gt=0)

    ''' + inline.replace("{check}", "")
    assert not hits(scan("cart.py", FLASK + model), "CG-BL-002")


def test_typed_input_model_in_another_file_clears_the_minimum_check() -> None:
    schema = textwrap.dedent('''
        class TransferIn(BaseModel):
            amount: int = Field(..., ge=1)
    ''')
    view = textwrap.dedent('''
        from fastapi import FastAPI
        app = FastAPI()

        @app.post("/wallet/transfer")
        def transfer(body: TransferIn):
            acct = Account.get(current_user_id())
            acct.balance -= body.amount
    ''')
    files = [SourceFile("schemas.py", "python", schema, len(schema)), SourceFile("views.py", "python", view, len(view))]
    endpoints, _ = api_security.analyze(files)
    res = logic.analyze(files, endpoints)
    assert not hits(res, "CG-BL-002")


# ------------------------------------------------------------------------------------------ CG-BL-003 / CG-BL-009 balances

def test_check_then_debit_without_a_lock_is_a_race_and_a_row_lock_clears_it() -> None:
    body = '''
        @app.route("/wallet/transfer", methods=["POST"])
        def transfer():
            amount = request.json["amount"]
            if amount <= 0:
                abort(400)
            sender = Account.query.filter_by(id=current_user.id){lock}.one()
            if sender.balance < amount:
                abort(400)
            sender.balance -= amount
            db.session.commit()
    '''
    racy = scan("wallet.py", FLASK + body.replace("{lock}", ""))
    assert hits(racy) == [("CG-BL-003", "transfer")]
    f = racy.findings[0]
    assert f.confidence == "potential" and f.severity == "high" and [s.kind for s in f.trace] == ["propagation", "sink"]
    assert not scan("wallet.py", FLASK + body.replace("{lock}", ".with_for_update()")).findings


def test_transaction_without_a_lock_is_downgraded_not_cleared() -> None:
    res = scan("wallet.py", FLASK + '''
        @app.route("/wallet/transfer", methods=["POST"])
        @transaction.atomic
        def transfer():
            amount = request.json["amount"]
            if amount <= 0:
                abort(400)
            sender = Account.objects.get(id=request.user.id)
            if sender.balance < amount:
                abort(400)
            sender.balance -= amount
            sender.save()
    ''')
    assert [(f.rule_id, f.confidence) for f in res.findings] == [("CG-BL-003", "needs_review")]


def test_checked_through_a_local_alias_counts_as_a_check() -> None:
    res = scan("wallet.py", FLASK + '''
        @app.route("/wallet/spend", methods=["POST"])
        def spend():
            amount = request.json["amount"]
            if amount <= 0:
                abort(400)
            acct = Account.query.get(current_user.id)
            available = acct.balance
            if available < amount:
                abort(400)
            acct.balance -= amount
    ''')
    assert hits(res) == [("CG-BL-003", "spend")]


def test_debit_with_no_check_at_all_is_cg_bl_009() -> None:
    res = scan("wallet.py", FLASK + '''
        @app.route("/wallet/spend", methods=["POST"])
        def spend():
            amount = request.json["amount"]
            if amount <= 0:
                abort(400)
            acct = Account.query.get(current_user.id)
            acct.balance -= amount
            db.session.commit()
    ''')
    assert hits(res) == [("CG-BL-009", "spend")]


def test_conditional_update_and_mongo_gte_are_atomic() -> None:
    py = scan("wallet.py", FLASK + '''
        @app.route("/wallet/spend", methods=["POST"])
        def spend():
            amount = request.json["amount"]
            if amount <= 0:
                abort(400)
            if Account.objects.get(pk=1).balance < amount:
                abort(400)
            Account.objects.filter(pk=1, balance__gte=amount).update(balance=F("balance") - amount)
    ''')
    assert not py.findings
    js = scan("stock.js", '''
        const app = require("express")();
        app.post("/stock/reserve", async (req, res) => {
          const qty = parseInt(req.body.quantity, 10);
          if (qty < 1) return res.sendStatus(400);
          await Product.updateOne({ _id: req.body.productId, stock: { $gte: qty } }, { $inc: { stock: -qty } });
          res.sendStatus(200);
        });
    ''')
    assert not [f for f in js.findings if f.rule_id != "CG-BL-007"]


def test_sequelize_decrement_after_a_balance_check_is_a_race() -> None:
    res = scan("routes/deluxe.ts", '''
        import { type Request, type Response } from 'express'
        export function upgrade () {
          return async (req: Request, res: Response) => {
            const wallet = await WalletModel.findOne({ where: { UserId: req.body.UserId } })
            if ((wallet != null) && wallet.balance < 49) {
              res.status(400).json({ error: 'Insufficient' })
              return
            } else {
              await WalletModel.decrement({ balance: 49 }, { where: { UserId: req.body.UserId } })
            }
          }
        }
        app.post('/rest/deluxe', utils.asyncHandler(upgrade()))
    ''')
    assert [f.rule_id for f in res.findings] == ["CG-BL-003"]
    assert res.routes_joined == 1  # wrapped handler factory joined to its closure


def test_refund_amount_from_request_without_an_upper_bound() -> None:
    body = '''
        @app.route("/refund", methods=["POST"])
        def refund():
            amount = request.json["amount"]
            if amount <= 0:
                abort(400)
            payment = Payment.query.get(request.json["payment_id"])
            {check}
            stripe.Refund.create(payment_intent=payment.intent, amount=amount)
    '''
    assert hits(scan("pay.py", FLASK + body.replace("{check}", "")), "CG-BL-009") == [("CG-BL-009", "refund")]
    assert not hits(scan("pay.py", FLASK + body.replace("{check}", "if amount > payment.amount - payment.refunded: abort(400)")), "CG-BL-009")


# ------------------------------------------------------------------------------------------ CG-BL-004 workflow state

def test_status_from_request_is_flagged_unless_allow_listed_or_role_checked() -> None:
    body = '''
        @app.route("/orders/<int:oid>", methods=["PATCH"])
        def update_order(oid):
            order = Order.query.get(oid)
            new = request.json["status"]
            {guard}
            order.status = new
            db.session.commit()
    '''
    flagged = scan("orders.py", FLASK + body.replace("{guard}", ""))
    assert hits(flagged) == [("CG-BL-004", "update_order")] and flagged.findings[0].severity == "medium"
    for guard in ('if new not in ("cancelled",): abort(400)', "if not current_user.is_admin: abort(403)",
                  "if not can_transition(order.status, new): abort(409)"):
        assert not scan("orders.py", FLASK + body.replace("{guard}", guard)).findings, guard


def test_payment_status_from_request_is_high_and_filters_are_not_writes() -> None:
    res = scan("orders.js", '''
        const app = require("express")();
        app.post("/orders/:id/pay", async (req, res) => {
          await Order.updateOne({ _id: req.params.id }, { payment_status: req.body.payment_status });
        });
        app.get("/orders", async (req, res) => {
          res.json(await Order.find({ status: req.query.status }));
        });
    ''')
    assert [(f.rule_id, f.severity) for f in res.findings] == [("CG-BL-004", "high")]


# ------------------------------------------------------------------------------------------ CG-BL-005 payment verification

def test_payment_marked_paid_from_a_redirect_parameter_but_not_after_retrieving_it() -> None:
    res = scan("pay.py", FLASK + '''
        @app.route("/payment/success")
        def payment_success():
            order = Order.query.get(request.args["order_id"])
            if request.args.get("status") == "success":
                order.status = "paid"
                db.session.commit()

        @app.route("/payment/success2")
        def payment_success_verified():
            session = stripe.checkout.Session.retrieve(request.args["session_id"])
            if session.payment_status == "paid":
                order = Order.query.get(session.metadata["order_id"])
                order.status = "paid"
    ''')
    assert hits(res) == [("CG-BL-005", "payment_success")]
    assert res.findings[0].trace[0].kind == "source"


def test_webhook_without_signature_check_and_go_return_handler() -> None:
    hook = scan("hooks.py", FLASK + '''
        @app.route("/webhooks/payment", methods=["POST"])
        def payment_webhook():
            event = request.get_json()
            order = Order.query.get(event["order_id"])
            order.is_paid = True
            db.session.commit()
    ''')
    assert [f.rule_id for f in hook.findings] == ["CG-BL-005"] and "notification" in hook.findings[0].message
    signed = scan("hooks.py", FLASK + '''
        @app.route("/webhooks/payment", methods=["POST"])
        def payment_webhook():
            event = stripe.Webhook.construct_event(request.data, request.headers["Stripe-Signature"], SECRET)
            order = Order.query.get(event["data"]["object"]["metadata"]["order_id"])
            order.is_paid = True
    ''')
    assert not signed.findings
    go = scan("pay.go", '''
        package handlers

        func PaymentReturn(w http.ResponseWriter, r *http.Request) {
            status := r.URL.Query().Get("status")
            if status == "success" {
                order.Status = "paid"
                db.Save(&order)
            }
        }
    ''')
    assert [f.rule_id for f in go.findings] == ["CG-BL-005"]


# ------------------------------------------------------------------------------------------ CG-BL-006 coupons

def test_coupon_applied_without_usage_tracking_is_needs_review() -> None:
    body = '''
        @app.route("/coupon/apply", methods=["POST"])
        def apply_coupon():
            code = request.json["code"]
            coupon = Coupon.query.filter_by(code=code{used}).first()
            cart = Cart.query.get(current_user.id)
            cart.discount = coupon.percent
            db.session.commit()
    '''
    res = scan("coupons.py", FLASK + body.replace("{used}", ""))
    assert [(f.rule_id, f.confidence) for f in res.findings] == [("CG-BL-006", "needs_review")]
    assert not scan("coupons.py", FLASK + body.replace("{used}", ", used=False")).findings


# ------------------------------------------------------------------------------------------ CG-BL-007 rate limiting

def test_business_routes_without_any_rate_limiting_and_a_global_limiter_clears_them() -> None:
    src = '''
        const app = require("express")();
        {limiter}
        app.post("/coupons/redeem", (req, res) => res.send("ok"));
        app.post("/orders", (req, res) => res.send("ok"));
        app.patch("/orders/:id", (req, res) => res.send("ok"));
        app.post("/login", (req, res) => res.send("ok"));
        app.get("/coupons", (req, res) => res.send("ok"));
    '''
    res = scan("server.js", src.replace("{limiter}", ""), rate_limit_rule=True)
    routes = sorted(f.extra["route"] for f in res.findings if f.rule_id == "CG-BL-007")
    assert routes == ["POST /coupons/redeem", "POST /orders"]  # login is covered by the API engine; GET and item updates are not flows
    assert all(f.confidence == "needs_review" for f in res.findings if f.rule_id == "CG-BL-007")
    limited = scan("server.js", src.replace("{limiter}", "app.use(rateLimit({ windowMs: 60000, max: 100 }));"), rate_limit_rule=True)
    assert not [f for f in limited.findings if f.rule_id == "CG-BL-007"] and limited.repo_rate_limited


# ------------------------------------------------------------------------------------------ CG-BL-008 float money

def test_float_money_in_models_and_java_but_not_tests_rates_or_display() -> None:
    py = scan("models.py", '''
        class Item(db.Model):
            price = db.Column(db.Float)
            tax_rate = db.Column(db.Float)
            weight = db.Column(db.Float)
    ''')
    assert [(f.rule_id, f.extra["param"]) for f in py.findings] == [("CG-BL-008", "price")]
    java = scan("Invoice.java", "public class Invoice {\n    private double totalPrice;\n    private BigDecimal amount;\n}\n")
    assert [f.extra["param"] for f in java.findings] == ["totalPrice"]
    assert not scan("tests/test_models.py", "price: float = 1.0\n").findings
    assert not scan("src/app/cart.component.ts", "this.total = parseFloat(res.price).toFixed(2)\n").findings


# ------------------------------------------------------------------------------------------ joining and general behaviour

def test_annotation_above_the_method_joins_the_route_to_it() -> None:
    res = scan("WalletController.java", '''
        @RestController
        public class WalletController {
            @PostMapping("/wallet/spend")
            public void spend(@RequestBody SpendRequest body) {
                Account acc = accounts.findById(currentUserId());
                acc.setBalance(acc.getBalance() - body.getAmount());
            }
        }
    ''')
    assert res.routes_joined == 1
    assert {f.rule_id for f in res.findings} >= {"CG-BL-009"}


def test_nothing_is_confirmed_and_fingerprints_are_stable_across_line_shifts() -> None:
    src = FLASK + '''
        @app.route("/checkout", methods=["POST"])
        def checkout():
            data = request.get_json()
            order = Order(total=data["total"])
    '''
    a = scan("shop.py", src)
    b = scan("shop.py", FLASK + "        # moved down\n        #\n" + src[len(FLASK):].lstrip("\n"))
    assert a.findings and all(f.confidence != "confirmed" for f in a.findings)
    assert [f.fingerprint for f in a.findings] == [f.fingerprint for f in b.findings]
    assert {f.rule_id for f in a.findings} <= set(logic.ALL_IDS)


def test_non_business_code_produces_no_findings_or_flows() -> None:
    res = scan("notes.py", FLASK + '''
        @app.route("/notes", methods=["POST"])
        def create_note():
            data = request.get_json()
            note = Note(title=data["title"], body=data["body"], count=data["count"])
            db.session.add(note)
            return {"id": note.id}

        @app.route("/stats")
        def stats():
            total = sum(n.words for n in Note.query.all())
            return {"total": total}
    ''')
    assert not res.findings and not res.flows


def test_flow_inventory_lists_categories_and_controls() -> None:
    res = scan("wallet.py", FLASK + '''
        @app.route("/wallet/transfer", methods=["POST"])
        def transfer():
            amount = request.json["amount"]
            if amount <= 0:
                abort(400)
            sender = Account.query.filter_by(id=current_user.id).with_for_update().one()
            if sender.balance < amount:
                abort(400)
            sender.balance -= amount
    ''')
    assert res.flows == [{"function": "transfer", "file": "wallet.py", "line": 4, "routes": ["POST /wallet/transfer"],
                          "categories": ["wallet"], "request_input": True, "controls": ["lock", "balance/stock check"], "findings": 0}]
    s = res.summary()
    assert s["flows"] == 1 and s["routes_joined_to_handler"] == 1 and s["findings_by_rule"] == {} and s["rules"] == len(logic.ALL_IDS)


def test_engine_is_registered_and_runs_inside_run_scan(tmp_path: Path) -> None:
    assert "business_logic" in engine.ALL_ENGINES and "business_logic" in engine.ENGINE_DESCRIPTIONS
    (tmp_path / "shop.py").write_text(FLASK + textwrap.dedent('''
        @app.route("/checkout", methods=["POST"])
        def checkout():
            data = request.get_json()
            order = Order(total=data["total"])
    '''), encoding="utf-8")
    res = engine.run_scan(tmp_path, ["business_logic"], intelligence=False, sbom=False)
    assert [s.status for s in res.statuses] == ["completed"]
    assert "CG-BL-001" in {f.rule_id for f in res.findings} and res.logic_result is not None


# ------------------------------------------------------------------------------------------ job and API

APP = FLASK + '''
@app.route("/wallet/spend", methods=["POST"])
def spend():
    amount = request.json["amount"]
    if amount <= 0:
        abort(400)
    acct = Account.query.get(current_user.id)
    if acct.balance < amount:
        abort(400)
    acct.balance -= amount

@app.route("/checkout", methods=["POST"])
def checkout():
    data = request.get_json()
    order = Order(total=data["total"])
'''


def test_job_writes_business_flows_and_the_api_serves_and_filters_them(client: TestClient, repo: StorageRepository, settings: Any,
                                                                        tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    project = make_project_for(repo, tmp_path)
    job = run_job(repo, settings, project, {"engines": ["business_logic"]})
    assert job.state in (ScanState.COMPLETED, ScanState.COMPLETED_WITH_WARNINGS), (job.errors, job.warnings)
    stored = json.loads(repo.read_scan_output(project.project_id, job.scan_id, "codeguard_findings.json"))
    assert {f["rule_id"] for f in stored["findings"]} >= {"CG-BL-001", "CG-BL-003"}
    url = f"/api/projects/{project.project_id}/scans/{job.scan_id}/codeguard/business-logic"
    body = client.get(url).json()
    assert body["summary"]["flows"] == 2 and body["limitations"]
    assert {f["function"] for f in body["flows"]} == {"spend", "checkout"}
    wallet = client.get(url + "?category=wallet").json()
    assert [f["function"] for f in wallet["flows"]] == ["spend"]
    assert client.get(url + "?category=nonsense").status_code == 422
    other = "prj_" + "e" * 32
    assert client.get(f"/api/projects/{other}/scans/{job.scan_id}/codeguard/business-logic").status_code == 404


# ------------------------------------------------------------------------------------------ flows split across helpers

def test_client_price_handed_to_a_service_method_is_followed_into_the_helper() -> None:
    res = scan("shop.py", FLASK + '''
        class OrderService:
            def place(self, user_id, total):
                order = Order(user_id=user_id, total=total)
                db.session.add(order)
                return order

        service = OrderService()

        @app.route("/checkout", methods=["POST"])
        def checkout():
            data = request.get_json()
            return service.place(data["user"], data["total"])
    ''')
    found = [f for f in res.findings if f.rule_id == "CG-BL-001"]
    assert [f.extra["function"] for f in found] == ["OrderService.place"]
    assert found[0].extra["route"] == "POST /checkout"
    assert found[0].extra["via"] == "OrderService.place"
    assert [s.description for s in found[0].trace][0].startswith("request value passed to OrderService.place")
    assert res.helper_runs >= 1


def test_server_side_price_lookup_in_the_helper_clears_the_flow() -> None:
    res = scan("shop.py", FLASK + '''
        class OrderService:
            def place(self, user_id, product_id, qty):
                product = Product.query.get(product_id)
                order = Order(user_id=user_id, total=product.price * qty)
                db.session.add(order)

        service = OrderService()

        @app.route("/checkout", methods=["POST"])
        def checkout():
            data = request.get_json()
            if int(data["qty"]) < 1:
                abort(400)
            return service.place(data["user"], data["product_id"], data["qty"])
    ''')
    assert hits(res, "CG-BL-001") == []


def test_check_in_the_handler_and_update_in_a_helper_is_a_race_unless_the_helper_locks() -> None:
    risky = scan("wallet.py", FLASK + '''
        def apply_debit(wallet, amount):
            wallet.balance -= amount
            db.session.commit()

        @app.route("/wallet/spend", methods=["POST"])
        def spend():
            data = request.get_json()
            wallet = Wallet.query.get(data["wallet_id"])
            if wallet.balance < 5:
                abort(402)
            apply_debit(wallet, 5)
    ''')
    assert [h for h in hits(risky, "CG-BL-003")] == [("CG-BL-003", "spend")]
    finding = next(f for f in risky.findings if f.rule_id == "CG-BL-003")
    assert "inside apply_debit" in finding.message
    safe = scan("wallet.py", FLASK + '''
        def apply_debit(wallet, amount):
            locked = Wallet.query.with_for_update().get(wallet.id)
            locked.balance -= amount
            db.session.commit()

        @app.route("/wallet/spend", methods=["POST"])
        def spend():
            data = request.get_json()
            wallet = Wallet.query.get(data["wallet_id"])
            if wallet.balance < 5:
                abort(402)
            apply_debit(wallet, 5)
    ''')
    assert hits(safe, "CG-BL-003") == []


def test_check_in_a_helper_and_update_in_the_handler_is_also_a_race() -> None:
    res = scan("wallet.py", FLASK + '''
        def has_funds(wallet, amount):
            return wallet.balance >= amount

        @app.route("/wallet/pay", methods=["POST"])
        def pay():
            data = request.get_json()
            wallet = Wallet.query.get(data["wallet_id"])
            if not has_funds(wallet, 5):
                abort(402)
            wallet.balance -= 5
            db.session.commit()
    ''')
    assert hits(res, "CG-BL-003") == [("CG-BL-003", "pay")]


def test_amount_from_the_request_debited_in_a_helper_without_any_balance_check() -> None:
    bad = scan("wallet.py", FLASK + '''
        class WalletService:
            def debit(self, wallet, amount):
                wallet.balance -= amount
                db.session.commit()

        svc = WalletService()

        @app.route("/wallet/withdraw", methods=["POST"])
        def withdraw():
            data = request.get_json()
            wallet = Wallet.query.get(data["wallet_id"])
            svc.debit(wallet, data["amount"])
    ''')
    assert ("CG-BL-009", "WalletService.debit") in hits(bad)
    good = scan("wallet.py", FLASK + '''
        class WalletService:
            def debit(self, wallet, amount):
                if wallet.balance < amount:
                    raise InsufficientFunds()
                wallet.balance -= amount
                db.session.commit()

        svc = WalletService()

        @app.route("/wallet/withdraw", methods=["POST"])
        def withdraw():
            data = request.get_json()
            wallet = Wallet.query.get(data["wallet_id"])
            svc.debit(wallet, data["amount"])
    ''')
    assert hits(good, "CG-BL-009") == []


def test_a_minimum_check_in_the_handler_covers_the_quantity_used_in_the_helper() -> None:
    template = FLASK + '''
        def reserve(item_id, quantity):
            item = Item.query.get(item_id)
            order = Order(item_id=item_id, quantity=quantity)
            db.session.add(order)

        @app.route("/order", methods=["POST"])
        def create_order():
            data = request.get_json()
            %s
            reserve(data["item_id"], data["quantity"])
    '''
    unchecked = scan("shop.py", template % "pass")
    assert any(f.rule_id == "CG-BL-002" and f.extra["function"] == "reserve" for f in unchecked.findings)
    checked = scan("shop.py", template % 'if int(data["quantity"]) < 1:\n                abort(400)')
    assert hits(checked, "CG-BL-002") == []


def test_a_call_that_does_not_resolve_to_one_function_is_not_followed() -> None:
    res = scan("shop.py", FLASK + '''
        class A:
            def place(self, total):
                db.session.add(Order(total=total))

        class B:
            def place(self, total):
                db.session.add(Order(total=total))

        @app.route("/checkout", methods=["POST"])
        def checkout():
            data = request.get_json()
            other.place(data["total"])
    ''')
    assert res.helper_runs == 0
    assert hits(res, "CG-BL-001") == []

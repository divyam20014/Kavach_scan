"""Rule metadata for the business-logic engine (CG-BL-*).

Every rule here describes a *lead*: a code shape that commonly carries a business-logic flaw (a price taken from the
client, a balance checked and then updated without a lock, a payment marked successful from a redirect parameter).
Static analysis cannot know the intended business rules, so nothing here is ever 'confirmed'; the evidence names the
request value, the statement that uses it and the control that was looked for and not found.
"""

from __future__ import annotations

from typing import Any

A01 = "A01:2021-Broken Access Control"
A04 = "A04:2021-Insecure Design"
A08 = "A08:2021-Software and Data Integrity Failures"
API3 = "API3:2023-Broken Object Property Level Authorization"
API6 = "API6:2023-Unrestricted Access to Sensitive Business Flows"

NOTE = ("Business-logic lead from static analysis of one function at a time. The intended business rule is not known to the scanner: "
        "a check performed in a helper, a service layer, a database constraint, a gateway or a schema in another file is not seen, "
        "so confirm the behaviour against the specification before treating this as a defect.")

RULES: dict[str, dict[str, Any]] = {
    "CG-BL-001": dict(title="Price or total taken from the request", severity="high", cwe=[472, 602], owasp=[A04, API3], explanation=NOTE,
                      impact="A caller can change the price, total or discount sent by the client and pay less than the server-side price, "
                             "or nothing at all.",
                      remediation="Compute prices, totals and discounts on the server from the catalogue and the cart; accept only item "
                                  "identifiers and quantities from the client, and reject a request whose client total differs.",
                      secure_example="price = Product.objects.get(pk=item_id).price  # never request.json['price']"),
    "CG-BL-002": dict(title="Request quantity or amount used without a minimum check", severity="medium", cwe=[839, 1284], owasp=[A04],
                      explanation=NOTE,
                      impact="A zero or negative quantity or amount reverses the operation: a negative transfer credits the sender, "
                             "a negative quantity lowers the order total or increases stock.",
                      remediation="Validate the value on the server before use (an integer, greater than zero, below a sane maximum), "
                                  "for example with a schema constraint such as gt=0 / @Positive / .positive().",
                      secure_example="if not isinstance(qty, int) or qty < 1 or qty > 100: abort(400)"),
    "CG-BL-003": dict(title="Balance or stock checked and then updated without a lock", severity="high", cwe=[367, 362], owasp=[A04, API6],
                      explanation=NOTE,
                      impact="Two concurrent requests can both pass the check before either writes, so a balance is spent twice, "
                             "stock goes negative or a single-use limit is exceeded.",
                      remediation="Make the check and the update one atomic step: a conditional UPDATE ... WHERE balance >= :amount "
                                  "(and test the affected row count), SELECT ... FOR UPDATE / select_for_update() inside a transaction, "
                                  "or optimistic locking with a version column.",
                      secure_example="updated = Account.objects.filter(pk=pk, balance__gte=amt).update(balance=F('balance') - amt)"),
    "CG-BL-004": dict(title="Workflow state written from the request", severity="medium", cwe=[841, 915], owasp=[A04, API3], explanation=NOTE,
                      impact="A caller can move an order, payment, approval or verification straight to a later state (for example "
                             "paid, approved or verified) and skip the steps that should lead there.",
                      remediation="Never copy a status from the request. Expose explicit actions (cancel, submit) that check the current "
                                  "state and the caller's role, and set the new state on the server from an allow-listed transition table.",
                      secure_example="if order.status != 'pending': abort(409)\norder.status = 'cancelled'"),
    "CG-BL-005": dict(title="Payment treated as successful without verifying it with the provider", severity="high", cwe=[345, 602],
                      owasp=[A08, A04], explanation=NOTE,
                      impact="A caller can open the success/return URL or forge a notification and receive the goods or service "
                             "without paying.",
                      remediation="Mark an order paid only after confirming the payment with the provider server-to-server (retrieve the "
                                  "payment/session by id and check its status and amount), or from a webhook whose signature is verified.",
                      secure_example="event = stripe.Webhook.construct_event(payload, sig_header, endpoint_secret)"),
    "CG-BL-006": dict(title="Coupon or voucher applied without single-use tracking", severity="medium", cwe=[837], owasp=[A04, API6],
                      explanation=NOTE,
                      impact="The same code can be redeemed repeatedly, by many accounts or beyond its limit, giving unlimited "
                             "discounts or credit.",
                      remediation="Record each redemption (per code and per user) in the same transaction that applies the benefit, "
                                  "enforce maximum uses and expiry, and reject a code that is used up.",
                      secure_example="Redemption.objects.create(coupon=c, user=request.user)  # unique (coupon, user)"),
    "CG-BL-007": dict(title="Sensitive business flow without rate limiting", severity="low", cwe=[799], owasp=[API6], explanation=NOTE,
                      impact="Automated clients can redeem, purchase, reserve, transfer or invite at machine speed (scalping, "
                             "enumeration of codes, referral abuse, draining stock).",
                      remediation="Apply per-user and per-IP rate limits to the flow, and add anti-automation (captcha, device checks, "
                                  "purchase limits) where the business impact warrants it.",
                      secure_example="@limiter.limit('5/minute')"),
    "CG-BL-008": dict(title="Money held as binary floating point", severity="low", cwe=[1339, 681], owasp=[A04], explanation=NOTE,
                      impact="Binary floating point cannot represent most decimal amounts exactly; rounding errors accumulate in totals, "
                             "can be exploited by splitting payments and make ledgers disagree.",
                      remediation="Store and compute money as integer minor units (cents) or a decimal type (Decimal, BigDecimal, "
                                  "decimal, NUMERIC) and round once, explicitly, at the boundary.",
                      secure_example="amount = Decimal(request.json['amount'])  # or integer cents"),
    "CG-BL-009": dict(title="Amount debited or refunded without a balance or limit check", severity="high", cwe=[840, 1284], owasp=[A04],
                      explanation=NOTE,
                      impact="A caller can spend more than the balance (going negative) or refund more than was paid.",
                      remediation="Compare the amount with the available balance or the refundable amount before the write, and do the "
                                  "comparison and the write atomically (see CG-BL-003).",
                      secure_example="if amount > payment.amount - payment.refunded: abort(400)"),
}
ALL_IDS = tuple(sorted(RULES))

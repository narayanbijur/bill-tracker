"""Tests for the Sent-based billed / outstanding / paid rule.

A bill counts toward billed, paid and outstanding only once it has
been sent — any status except Draft — for both Final and pro forma
bills. Draft bills count nowhere until their status becomes Sent.

Figures, by status:
- Billed: totals of every non-Draft bill (Sent, Part-paid, Paid,
  Overdue, Settled, Balance billed), Final and pro forma alike.
- Paid: cash actually received on those bills (SUM(payments.amount);
  never TDS, never bill totals).
- Outstanding: total - cash - TDS on bills still open for payment
  (Sent, Part-paid, Overdue). Paid, Settled and Balance billed bills
  contribute zero.

Run:  python3 -m unittest discover -s tests -v
from the bill-tracker-app directory.
"""
import http.cookiejar
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as appmod  # noqa: E402


def bill(bid, total, status, kind="Final", paid=0):
    return {"id": bid, "total": total, "status": status,
            "bill_kind": kind, "amount_paid": paid}


# Fixture used by the helper tests (totals in rupees):
#   1 Final Sent 11800, no payment
#   2 Final Draft 5900
#   3 Pro forma Sent 23600, no payment
#   4 Pro forma Draft 1180
#   5 Final Part-paid 11800, cash 5000, TDS 1000
#   6 Final Paid 11800, cash 10000, TDS 1800
#   7 Final Settled 11800, cash 5000, TDS 0
#   8 Final Balance billed 5900, cash 2950
#   9 Final Overdue 11800, no payment
#  10 Final Sent 11800, no payment
# Expected: billed 100300, paid 22950, tds 2800,
#           writeoff 9750, outstanding 64800.
FIXTURE_BILLS = [
    bill(1, 11800, "Sent"),
    bill(2, 5900, "Draft"),
    bill(3, 23600, "Sent", "Pro forma"),
    bill(4, 1180, "Draft", "Pro forma"),
    bill(5, 11800, "Part-paid", paid=5000),
    bill(6, 11800, "Paid", paid=10000),
    bill(7, 11800, "Settled", paid=5000),
    bill(8, 5900, "Balance billed", paid=2950),
    bill(9, 11800, "Overdue"),
    bill(10, 11800, "Sent"),
]
FIXTURE_CASH = {5: 5000, 6: 10000, 7: 5000, 8: 2950}
FIXTURE_TDS = {5: 1000, 6: 1800}


class TestCountsTowardBilling(unittest.TestCase):
    def test_draft_counts_nowhere(self):
        self.assertFalse(appmod.counts_toward_billing(bill(1, 100, "Draft")))
        self.assertFalse(appmod.counts_toward_billing(
            bill(1, 100, "Draft", "Pro forma")))

    def test_every_other_status_counts(self):
        for status in ("Sent", "Part-paid", "Paid", "Overdue",
                       "Settled", "Balance billed"):
            self.assertTrue(appmod.counts_toward_billing(
                bill(1, 100, status)), status)
            self.assertTrue(appmod.counts_toward_billing(
                bill(1, 100, status, "Pro forma")), status + " pro forma")


class TestBillingTotals(unittest.TestCase):
    def test_full_fixture(self):
        tot = appmod.billing_totals(FIXTURE_BILLS, FIXTURE_CASH, FIXTURE_TDS)
        self.assertEqual(tot["billed"], 100300)
        self.assertEqual(tot["paid"], 22950)
        self.assertEqual(tot["tds"], 2800)
        self.assertEqual(tot["writeoff"], 9750)
        self.assertEqual(tot["outstanding"], 64800)
        # The dashboard identity must hold exactly.
        self.assertEqual(
            tot["billed"] - tot["paid"] - tot["tds"] - tot["writeoff"],
            tot["outstanding"])

    def test_draft_final_excluded(self):
        tot = appmod.billing_totals(
            [bill(1, 5900, "Draft")], {}, {})
        self.assertEqual(
            (tot["billed"], tot["paid"], tot["outstanding"]), (0, 0, 0))

    def test_sent_final_included(self):
        tot = appmod.billing_totals(
            [bill(1, 11800, "Sent")], {}, {})
        self.assertEqual((tot["billed"], tot["outstanding"]), (11800, 11800))

    def test_sent_proforma_included(self):
        tot = appmod.billing_totals(
            [bill(1, 23600, "Sent", "Pro forma")], {}, {})
        self.assertEqual((tot["billed"], tot["outstanding"]), (23600, 23600))

    def test_draft_proforma_excluded(self):
        tot = appmod.billing_totals(
            [bill(1, 1180, "Draft", "Pro forma")], {}, {})
        self.assertEqual(
            (tot["billed"], tot["paid"], tot["outstanding"]), (0, 0, 0))

    def test_partpaid_balance_with_tds(self):
        # 11800 total, 5000 cash received, 1000 TDS deducted.
        tot = appmod.billing_totals(
            [bill(1, 11800, "Part-paid", paid=5000)],
            {1: 5000}, {1: 1000})
        self.assertEqual(tot["billed"], 11800)
        self.assertEqual(tot["paid"], 5000)
        self.assertEqual(tot["tds"], 1000)
        self.assertEqual(tot["outstanding"], 5800)

    def test_paid_bill_tds_never_counts_as_received(self):
        # Paid in full through cash 10000 + TDS 1800: money received
        # is 10000, not the 11800 bill total.
        tot = appmod.billing_totals(
            [bill(1, 11800, "Paid", paid=10000)],
            {1: 10000}, {1: 1800})
        self.assertEqual(tot["billed"], 11800)
        self.assertEqual(tot["paid"], 10000)
        self.assertEqual(tot["outstanding"], 0)

    def test_settled_and_balance_billed_are_writeoff_not_outstanding(self):
        tot = appmod.billing_totals(
            [bill(1, 11800, "Settled", paid=5000),
             bill(2, 5900, "Balance billed", paid=2950)],
            {1: 5000, 2: 2950}, {})
        self.assertEqual(tot["billed"], 17700)
        self.assertEqual(tot["paid"], 7950)
        self.assertEqual(tot["writeoff"], 9750)
        self.assertEqual(tot["outstanding"], 0)

    def test_overdue_counts_in_outstanding(self):
        # An Overdue bill is a Sent bill gone past its due date: its
        # balance is still outstanding.
        tot = appmod.billing_totals(
            [bill(1, 11800, "Overdue")], {}, {})
        self.assertEqual((tot["billed"], tot["outstanding"]), (11800, 11800))

    def test_legacy_cash_without_payment_rows(self):
        # Bills recorded before payment history tracking existed can
        # carry amount_paid with no payment rows; that cash was still
        # received and must count.
        tot = appmod.billing_totals(
            [bill(1, 11800, "Part-paid", paid=5000)], {}, {})
        self.assertEqual(tot["paid"], 5000)
        self.assertEqual(tot["outstanding"], 6800)


class TestCashAndTdsMaps(unittest.TestCase):
    def test_cash_by_bill_and_tds_by_bill(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_db = appmod.DB
            appmod.DB = os.path.join(tmp, "bill_tracker.db")
            try:
                appmod.init_db()
                con = appmod.db()
                con.execute(
                    "INSERT INTO clients (name) VALUES ('Acme')")
                con.execute(
                    """INSERT INTO bills (bill_no, client_id, period_label,
                        bill_date, amount, total, status) VALUES
                        ('BILL-1', 1, '2026-04', '2026-04-01', 10000, 11800, 'Sent'),
                        ('BILL-2', 1, '2026-05', '2026-05-01', 10000, 11800, 'Sent')""")
                con.execute(
                    """INSERT INTO payments (bill_id, amount, tds_amount)
                        VALUES (1, 5000, 1000), (1, 2000, 0), (2, 10000, 1800)""")
                con.commit()
                self.assertEqual(appmod.cash_by_bill(con), {1: 7000, 2: 10000})
                self.assertEqual(appmod.tds_by_bill(con), {1: 1000, 2: 1800})
                con.close()
            finally:
                appmod.DB = old_db


class LiveServerTest(unittest.TestCase):
    """End-to-end tests against a real server on a throwaway database."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_db = appmod.DB
        appmod.DB = os.path.join(self.tmp.name, "bill_tracker.db")
        appmod.init_db()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), appmod.H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)
        self.thread.start()
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))
        self.login("admin", "admin123")

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        appmod.DB = self.old_db
        self.tmp.cleanup()

    # -- HTTP helpers -------------------------------------------------
    def request(self, path, data=None, headers=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        body = urllib.parse.urlencode(data).encode() if data else None
        req = urllib.request.Request(url, data=body, headers=headers or {})
        try:
            with self.opener.open(req) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def login(self, username, password):
        status, _ = self.request("/login", {"username": username,
                                            "password": password})
        self.assertIn(status, (200, 303))

    def create_client(self, name):
        self.request("/clients", {"name": name, "gstin": "", "contact": "",
                                  "phone": "", "email": "", "office": "",
                                  "cycle": "Monthly", "fee": "0"})
        con = appmod.db()
        row = con.execute("SELECT id FROM clients WHERE name=?",
                          (name,)).fetchone()
        con.close()
        return row["id"]

    def create_bill(self, client_id, period, amount, status=None,
                    kind="Final", heading=""):
        data = {"client_id": str(client_id), "period_label": period,
                "bill_date": "2026-04-01", "due_date": "2026-05-01",
                "amount": str(amount), "gst_percent": "18",
                "notes": "", "issued_by": "", "bill_kind": kind,
                "heading": heading or f"Head {period} {kind}"}
        if status is not None:
            data["status"] = status
        self.request("/bills", data)
        con = appmod.db()
        row = con.execute(
            "SELECT id, bill_no, status FROM bills WHERE client_id=? "
            "AND period_label=? AND bill_kind=?",
            (client_id, period, kind)).fetchone()
        con.close()
        return row["id"], row["bill_no"], row["status"]

    def record_payment(self, bill_id, amount, tds=0, final=False):
        data = {"bill_id": str(bill_id), "amount": str(amount),
                "tds_amount": str(tds), "pay_date": "2026-04-10",
                "mode": "Bank transfer", "note": ""}
        if final:
            data["final_settlement"] = "on"
        return self.request("/bill-payment", data)

    def set_status(self, bill_no, status):
        return self.request("/bill-status",
                            {"bill_no": bill_no, "status": status})

    @staticmethod
    def money(html, value):
        return ("&#8377;%s" % format(value, ",.2f")).encode() in html

    @staticmethod
    def kpis(html):
        """Admin dashboard KPI figures, as floats."""
        import re
        out = {}
        for label, key in (("Total billed", "billed"),
                           ("Paid", "paid"),
                           ("Outstanding", "outstanding")):
            m = re.search(re.escape(label) + r"</span><b[^>]*>(?:<a[^>]*>)?&#8377;([\d,]+\.\d{2})(?:</a>)?</b>",
                          html.decode())
            out[key] = float(m.group(1).replace(",", "")) if m else None
        return out

    # -- Tests --------------------------------------------------------
    def test_new_bill_defaults_to_sent(self):
        cid = self.create_client("Default Co")
        _, _, status = self.create_bill(cid, "2026-04", 10000)
        self.assertEqual(status, "Sent")
        _, form = self.request("/bills")
        self.assertIn(b"<option selected>Sent</option>", form)

    def test_dashboard_figures_end_to_end(self):
        cid = self.create_client("Fixture Co")
        self.create_bill(cid, "2026-04", 10000, "Sent", "Final")
        self.create_bill(cid, "2026-05", 5000, "Draft", "Final")
        self.create_bill(cid, "2026-06", 20000, "Sent", "Pro forma")
        self.create_bill(cid, "2026-07", 1000, "Draft", "Pro forma")
        part_id, _, _ = self.create_bill(cid, "2026-08", 10000, "Sent")
        self.record_payment(part_id, 5000, tds=1000)
        paid_id, _, _ = self.create_bill(cid, "2026-09", 10000, "Sent")
        self.record_payment(paid_id, 10000, tds=1800)
        settled_id, _, _ = self.create_bill(cid, "2026-10", 10000, "Sent")
        self.record_payment(settled_id, 5000, final=True)
        bal_id, _, _ = self.create_bill(cid, "2026-11", 5000, "Sent")
        self.record_payment(bal_id, 2950)
        self.request("/raise-balance-bill",
                     {"bill_id": str(bal_id), "bill_date": "2026-04-15"})
        over_id, over_no, _ = self.create_bill(cid, "2026-12", 10000, "Sent")
        self.set_status(over_no, "Overdue")
        self.create_bill(cid, "2027-01", 10000, "Sent")

        _, html = self.request("/dashboard")
        # Billed 100300, Paid 22950 (cash only, never TDS),
        # Outstanding 64800. Draft bills (5900 + 1180 + 2950 balance
        # bill) total 10030 and are shown as not counted.
        self.assertTrue(self.money(html, 100300), "billed")
        self.assertTrue(self.money(html, 22950), "paid")
        self.assertTrue(self.money(html, 64800), "outstanding")
        self.assertTrue(self.money(html, 10030), "draft total")
        self.assertIn(b"Draft bills (not counted above)", html)
        self.assertNotIn(b"Pro forma bills (not counted above)", html)

    def test_draft_counts_from_the_day_it_is_sent(self):
        cid = self.create_client("Switch Co")
        _, html_before = self.request("/dashboard")
        before = self.kpis(html_before)
        bill_id, bill_no, _ = self.create_bill(cid, "2026-04", 10000,
                                               "Draft")
        _, html_draft = self.request("/dashboard")
        self.assertEqual(before, self.kpis(html_draft),
                         "a Draft bill must not move any dashboard figure")
        self.set_status(bill_no, "Sent")
        _, html_sent = self.request("/dashboard")
        after = self.kpis(html_sent)
        self.assertEqual(after["billed"], before["billed"] + 11800)
        self.assertEqual(after["outstanding"],
                         before["outstanding"] + 11800)

    def test_staff_dashboard_mirrors_rule(self):
        self.request("/users", {"username": "staff1", "password": "staffpass1",
                                "confirm": "staffpass1", "role": "staff"})
        # An admin bill the staff member must not see.
        admin_cid = self.create_client("Admin Co")
        self.create_bill(admin_cid, "2026-04", 10000, "Sent")
        self.login("staff1", "staffpass1")
        cid = self.create_client("Staff Co")
        self.create_bill(cid, "2026-04", 10000, "Sent", "Final")
        self.create_bill(cid, "2026-05", 5000, "Draft", "Final")
        self.create_bill(cid, "2026-06", 20000, "Sent", "Pro forma")
        _, html = self.request("/dashboard")
        # Own Sent bills only: 11800 + 23600 = 35400.
        self.assertTrue(self.money(html, 35400), "my outstanding")
        self.assertNotIn(b"&#8377;47,200.00", html)

    def test_staff_overdue_list_shows_balance(self):
        self.request("/users", {"username": "staff2", "password": "staffpass2",
                                "confirm": "staffpass2", "role": "staff"})
        self.login("staff2", "staffpass2")
        cid = self.create_client("Staff2 Co")
        _, bill_no, _ = self.create_bill(cid, "2026-04", 10000, "Sent")
        self.set_status(bill_no, "Overdue")
        _, html = self.request("/dashboard")
        self.assertIn(b"My overdue bills", html)
        self.assertTrue(self.money(html, 11800), "overdue balance")

    def test_client_page_totals(self):
        cid = self.create_client("Client Co")
        self.create_bill(cid, "2026-04", 10000, "Sent", "Final")
        self.create_bill(cid, "2026-05", 20000, "Sent", "Pro forma")
        self.create_bill(cid, "2026-06", 5000, "Draft", "Final")
        part_id, _, _ = self.create_bill(cid, "2026-07", 10000, "Sent")
        self.record_payment(part_id, 5000, tds=1000)
        _, html = self.request(f"/clients/{cid}")
        # Total 47200, Paid 5000, TDS 1000, Outstanding 41200,
        # Draft 5900 shown separately.
        self.assertTrue(self.money(html, 47200), "total for client")
        self.assertTrue(self.money(html, 5000), "paid")
        self.assertTrue(self.money(html, 1000), "tds")
        self.assertTrue(self.money(html, 41200), "outstanding")
        self.assertTrue(self.money(html, 5900), "draft total")
        self.assertIn(b"Draft bills for this client", html)

    def _outstanding_fixture(self, cid):
        """Bills for the outstanding-view tests. Returns bill numbers.

        Sent unpaid 10000 (total 11800), Part-paid 10000 (cash 5000,
        TDS 1000, balance 5800), Paid in full 10000, Draft 5000,
        Settled 10000 (cash 5000), Pro forma Sent 20000 (total 23600),
        Overdue 10000. Remaining total 53000, cash on outstanding
        bills 5000."""
        _, sent_no, _ = self.create_bill(cid, "2026-04", 10000, "Sent")
        part_id, part_no, _ = self.create_bill(cid, "2026-05", 10000, "Sent")
        self.record_payment(part_id, 5000, tds=1000)
        paid_id, paid_no, _ = self.create_bill(cid, "2026-06", 10000, "Sent")
        self.record_payment(paid_id, 10000, tds=1800)
        _, draft_no, _ = self.create_bill(cid, "2026-07", 5000, "Draft")
        settled_id, settled_no, _ = self.create_bill(
            cid, "2026-08", 10000, "Sent")
        self.record_payment(settled_id, 5000, final=True)
        _, pro_no, _ = self.create_bill(cid, "2026-09", 20000, "Sent",
                                        "Pro forma")
        _, over_no, _ = self.create_bill(cid, "2026-10", 10000, "Sent")
        self.set_status(over_no, "Overdue")
        return {"sent": sent_no, "part": part_no, "paid": paid_no,
                "draft": draft_no, "settled": settled_no,
                "proforma": pro_no, "overdue": over_no}

    def test_outstanding_view_admin(self):
        cid = self.create_client("Outstanding Co")
        nos = self._outstanding_fixture(cid)
        _, html = self.request("/outstanding")
        # Remaining tab is the default: only Sent / Part-paid / Overdue
        # bills with a balance above zero, no Drafts, no Paid/Settled.
        for key in ("sent", "part", "proforma", "overdue"):
            self.assertIn(nos[key].encode(), html, key)
        for key in ("draft", "paid", "settled"):
            self.assertNotIn(nos[key].encode(), html, key)
        self.assertIn(b"Remaining &#8377;53,000.00", html)
        self.assertIn(b"Paid &#8377;5,000.00", html)
        self.assertIn(b"Total still due on these bills: &#8377;53,000.00",
                      html)
        # Paid tab: only bills with cash received, total is the cash
        # received on those bills; fully-paid and unpaid bills are out.
        _, html = self.request("/outstanding?view=paid")
        self.assertIn(nos["part"].encode(), html)
        self.assertNotIn(nos["sent"].encode(), html)
        self.assertNotIn(nos["paid"].encode(), html)
        self.assertNotIn(nos["proforma"].encode(), html)
        self.assertIn(b"Total cash received on these bills: &#8377;5,000.00",
                      html)

    def test_outstanding_view_staff_sees_own_only(self):
        admin_cid = self.create_client("Admin Out Co")
        _, admin_no, _ = self.create_bill(admin_cid, "2026-04", 10000,
                                          "Sent")
        self.request("/users", {"username": "staff3", "password": "staffpass3",
                                "confirm": "staffpass3", "role": "staff"})
        self.login("staff3", "staffpass3")
        cid = self.create_client("Staff Out Co")
        _, own_no, _ = self.create_bill(cid, "2026-04", 10000, "Sent")
        self.create_bill(cid, "2026-05", 5000, "Draft")
        _, html = self.request("/outstanding")
        self.assertIn(own_no.encode(), html)
        self.assertNotIn(admin_no.encode(), html)
        self.assertIn(b"Remaining &#8377;11,800.00", html)
        _, html = self.request("/outstanding?view=paid")
        self.assertIn(b"Paid &#8377;0.00", html)
        self.assertIn(b"No payments received on outstanding bills yet.",
                      html)

    def test_bills_page_paid_remaining_tabs(self):
        cid = self.create_client("Tabs Co")
        _, sent_no, _ = self.create_bill(cid, "2026-04", 10000, "Sent")
        _, draft_no, _ = self.create_bill(cid, "2026-05", 5000, "Draft")
        part_id, part_no, _ = self.create_bill(cid, "2026-06", 10000, "Sent")
        self.record_payment(part_id, 5000, tds=1000)
        paid_id, paid_no, _ = self.create_bill(cid, "2026-07", 10000, "Sent")
        self.record_payment(paid_id, 10000, tds=1800)
        # Plain Bills page is unchanged: every bill is listed.
        _, html = self.request("/bills")
        for no in (sent_no, draft_no, part_no, paid_no):
            self.assertIn(f">{no}</a>".encode(), html, no)
        # Remaining tab: Sent + Part-paid only; Draft and fully-paid out.
        _, html = self.request("/bills?view=remaining")
        self.assertIn(f">{sent_no}</a>".encode(), html)
        self.assertIn(f">{part_no}</a>".encode(), html)
        self.assertNotIn(f">{draft_no}</a>".encode(), html)
        self.assertNotIn(f">{paid_no}</a>".encode(), html)
        self.assertIn(b"Remaining &#8377;17,600.00", html)
        self.assertIn(b"Total still due on these bills: &#8377;17,600.00",
                      html)
        # Paid tab: bills with cash received; Draft and unpaid bills out.
        _, html = self.request("/bills?view=paid")
        self.assertIn(f">{part_no}</a>".encode(), html)
        self.assertIn(f">{paid_no}</a>".encode(), html)
        self.assertNotIn(f">{sent_no}</a>".encode(), html)
        self.assertNotIn(f">{draft_no}</a>".encode(), html)
        self.assertIn(b"Paid &#8377;15,000.00", html)
        self.assertIn(b"Total cash received on these bills: &#8377;15,000.00",
                      html)

    def test_outstanding_kpi_is_clickable(self):
        cid = self.create_client("Kpi Co")
        self.create_bill(cid, "2026-04", 10000, "Sent")
        _, html = self.request("/dashboard")
        self.assertIn(b'href="/outstanding"', html)
        self.request("/users", {"username": "staff4", "password": "staffpass4",
                                "confirm": "staffpass4", "role": "staff"})
        self.login("staff4", "staffpass4")
        _, html = self.request("/dashboard")
        self.assertIn(b'href="/outstanding"', html)

    def test_export_summary_follows_the_rule(self):
        import openpyxl
        cid = self.create_client("Export Co")
        self.create_bill(cid, "2026-04", 10000, "Sent", "Final")
        self.create_bill(cid, "2026-05", 20000, "Sent", "Pro forma")
        self.create_bill(cid, "2026-06", 5000, "Draft", "Final")
        part_id, _, _ = self.create_bill(cid, "2026-07", 10000, "Sent")
        self.record_payment(part_id, 5000, tds=1000)
        status, data = self.request("/export.xlsx")
        self.assertEqual(status, 200)
        with tempfile.NamedTemporaryFile(suffix=".xlsx",
                                        delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name
        try:
            wb = openpyxl.load_workbook(tmp_path, data_only=True)
            self.assertIn("Summary", wb.sheetnames)
            rows = {r[0]: r[1] for r in wb["Summary"].iter_rows(
                min_row=2, values_only=True)}
            self.assertEqual(
                rows["Billed (bills Sent, Final and pro forma)"], 47200)
            self.assertEqual(rows["Cash received"], 5000)
            self.assertEqual(rows["TDS deducted by clients"], 1000)
            self.assertEqual(rows["Settled / written off"], 0)
            self.assertEqual(rows["Outstanding"], 41200)
            self.assertEqual(rows["Draft bills (not counted above)"], 5900)
        finally:
            os.unlink(tmp_path)


if __name__ == "__main__":
    unittest.main()

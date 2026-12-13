#!/usr/bin/env python3
# this is made by Adam Iskandar @adamiiskandr
"""End-to-end UI test + screenshot capture against a RUNNING stack (demo data loaded).
  BASE_URL=http://localhost:5173 ADMIN_PASSWORD=... [SCREENSHOT_DIR=docs/screenshots] [CHROMIUM_PATH=/path/to/chrome] python scripts/e2e_ui.py
Flow: login (bad then good) -> dashboard -> critical alert -> triage -> incident -> events -> threat intel -> report -> logout."""
import os, sys
from pathlib import Path
from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("BASE_URL", "http://localhost:5173").rstrip("/")
PW = os.environ["ADMIN_PASSWORD"]
OUT = Path(os.environ.get("SCREENSHOT_DIR", "docs/screenshots"))
OUT.mkdir(parents=True, exist_ok=True)
RANGE = ("2026-12-09T00:00", "2026-12-10T00:00")  # demo data is dated 2026-12-09
errors: list[str] = []


def shot(page, name):
    page.wait_for_timeout(400)
    page.screenshot(path=str(OUT / f"{name}.png"), full_page=True)
    print("screenshot", name)


def pick_range(page):
    page.select_option("select[aria-label='Time range']", "custom") if page.locator("select[aria-label='Time range']").count() else None
    ins = page.locator("input[type=datetime-local]")
    ins.nth(0).fill(RANGE[0]); ins.nth(1).fill(RANGE[1])


with sync_playwright() as pw:
    kw = {"executable_path": os.environ["CHROMIUM_PATH"]} if os.environ.get("CHROMIUM_PATH") else {}
    browser = pw.chromium.launch(args=["--no-sandbox"], **kw)
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
    page.on("console", lambda m: m.type == "error" and "401" not in m.text and "409" not in m.text and errors.append(f"console: {m.text}"))
    page.on("dialog", lambda d: d.accept(d.default_value))

    # 1. login: wrong password is rejected, right one works
    page.goto(BASE)
    shot(page, "01-login")
    page.fill("input[name=u]", "admin"); page.fill("input[name=p]", "wrong-password"); page.click("button:has-text('Sign in')")
    expect(page.get_by_role("alert")).to_contain_text("Invalid credentials")
    page.fill("input[name=p]", PW); page.click("button:has-text('Sign in')")
    expect(page.get_by_role("heading", name="Dashboard")).to_be_visible()

    # 2. dashboard from stored data
    pick_range(page)
    expect(page.get_by_text("SIMULATED demo data")).to_be_visible()
    expect(page.locator(".kpi").first).not_to_have_text("0")
    expect(page.get_by_text("Recent alerts")).to_be_visible()
    shot(page, "02-dashboard")

    # 3. alerts -> critical alert detail with evidence + explanation
    page.goto(f"{BASE}/#/alerts?severity=critical")
    expect(page.get_by_role("heading", name="Alerts")).to_be_visible()
    shot(page, "03-alerts")
    page.locator("tr.click", has_text="ALX-003").click()
    expect(page.get_by_text("Why this alert fired")).to_be_visible()
    expect(page.get_by_text("Evidence (")).to_be_visible()
    page.locator("tr.click", has_text="ssh_login_failed").first.click()  # expand raw log
    expect(page.locator("pre", has_text="Failed password").first).to_be_visible()
    page.get_by_role("button", name="Assign to me").click()
    page.locator("select").first.select_option("investigating")
    page.get_by_placeholder("Add a note").fill("Confirmed repeated failures from a single external source.")
    page.get_by_role("button", name="Add", exact=True).click()
    expect(page.get_by_text("Confirmed repeated failures")).to_be_visible()
    shot(page, "04-alert-detail")

    # 4. incident from alert, with timeline
    page.get_by_role("button", name="Create incident").click()
    expect(page.get_by_text("Timeline")).to_be_visible()
    page.locator("select").first.select_option("contained")
    page.get_by_placeholder("Add investigation note").fill("Source blocked upstream by the network team.")
    page.get_by_role("button", name="Add", exact=True).click()
    expect(page.get_by_text("alert linked")).to_be_visible()
    expect(page.get_by_text("Source blocked upstream")).to_be_visible()
    shot(page, "05-incident")

    # 5. event explorer: normalized vs raw side by side
    page.goto(f"{BASE}/#/events?source_ip=203.0.113.50&since={RANGE[0]}&until={RANGE[1]}")
    page.locator("tr.click").first.click()
    expect(page.get_by_text("Raw log (original)")).to_be_visible()
    shot(page, "06-events")

    # 6. threat intel: add local indicator -> ALX-010 fires
    page.goto(f"{BASE}/#/intel")
    page.get_by_placeholder("IP address").fill("203.0.113.50"); page.get_by_placeholder("Note / source").fill("simulated lab indicator")
    page.get_by_role("button", name="Add", exact=True).click()
    expect(page.get_by_text("Indicator added")).to_be_visible()
    shot(page, "07-threat-intel")
    page.goto(f"{BASE}/#/alerts?severity=critical")
    expect(page.locator("tr.click", has_text="ALX-010")).to_be_visible()

    # 7. rules, sources
    page.goto(f"{BASE}/#/rules"); page.get_by_role("button", name="SSH brute-force pattern").click(); shot(page, "08-rules")
    page.goto(f"{BASE}/#/sources"); expect(page.get_by_text("Recent ingestion jobs")).to_be_visible(); shot(page, "09-sources")

    # 8. report preview + PDF download
    page.goto(f"{BASE}/#/reports")
    page.select_option("select[aria-label='Period']", "custom")
    ins = page.locator("input[type=datetime-local]"); ins.nth(0).fill(RANGE[0]); ins.nth(1).fill(RANGE[1])
    page.get_by_role("button", name="Preview").click()
    expect(page.get_by_role("heading", name="Security Summary")).to_be_visible()
    expect(page.get_by_text("Timezone: UTC")).to_be_visible()
    shot(page, "10-report")
    r = page.request.get(f"{BASE}/api/v1/reports?type=critical_alerts&format=pdf&download=true&since=2026-12-09T00:00:00Z&until=2026-12-10T00:00:00Z")
    assert r.status == 200 and r.body()[:4] == b"%PDF", "PDF export failed"

    # 9. admin pages
    page.goto(f"{BASE}/#/users"); expect(page.get_by_role("heading", name="User Management")).to_be_visible(); shot(page, "11-users")
    page.goto(f"{BASE}/#/settings"); expect(page.get_by_role("heading", name="Audit log")).to_be_visible()
    page.locator("h2:has-text('Audit log') ~ div select, .card:has(h2:has-text('Audit log')) select").first.select_option("alert_updated")
    expect(page.locator("td", has_text="alert_updated").first).to_be_visible(); shot(page, "12-settings-audit")

    # 10. logout
    page.get_by_role("button", name="Sign out").click()
    expect(page.locator("input[name=u]")).to_be_visible()
    browser.close()

if errors:
    print("BROWSER ERRORS:", *errors, sep="\n  "); sys.exit(1)
print("E2E UI: all steps passed")

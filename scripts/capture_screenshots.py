"""Verify all 5 SafeX Streamlit pages live and capture genuine 1440x900 screenshots."""

from __future__ import annotations

from pathlib import Path
from playwright.sync_api import sync_playwright

CHROME_PATH = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
OUT_DIR = Path(__file__).resolve().parent.parent / "assets" / "screenshots"

PAGES = [
    ("Overview", "01_overview.png"),
    ("Live Monitoring", "02_live_monitoring.png"),
    ("File Integrity", "03_file_integrity.png"),
    ("Investigation Centre", "04_investigation_centre.png"),
    ("Reports", "05_reports.png"),
]


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path=CHROME_PATH,
            headless=True,
            args=["--no-sandbox", "--disable-gpu"],
        )
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto("http://localhost:8501", wait_until="networkidle", timeout=30000)
        page.wait_for_timeout(3000)

        for label, filename in PAGES:
            radio = page.locator(f'[data-testid="stSidebar"] label:has-text("{label}")').first
            radio.click()
            page.wait_for_timeout(2500)

            # Check for any Streamlit exception boxes
            exceptions = page.locator('[data-testid="stException"]').count()
            if exceptions > 0:
                raise RuntimeError(f"Streamlit exception detected on page: {label}")

            out_file = OUT_DIR / filename
            page.screenshot(path=str(out_file), full_page=False)
            print(f"[Screenshot] Saved {out_file} (0 exceptions)")

        browser.close()


if __name__ == "__main__":
    main()

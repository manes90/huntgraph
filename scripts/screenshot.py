# Screenshot the HuntGraph demo in both modes (live server + static Pages).
# Usage: python3 scripts/screenshot.py
# Requires the playwright venv + a running huntgraph server on :8901.
import asyncio
from playwright.async_api import async_playwright

OUT = "/home/hatch/workspace/hackathons/relate-neo4j-2026/screenshots"

async def shoot(page, url, prefix):
    await page.goto(url, wait_until="networkidle")
    await page.wait_for_selector("#exposure-result table", timeout=15000)
    await page.wait_for_timeout(600)
    await page.screenshot(path=f"{OUT}/{prefix}-1-exposure.png", full_page=True)
    # Radar tab
    await page.click("button[data-tab='radar']")
    await page.click("#radar-run")
    await page.wait_for_selector("#radar-result table", timeout=15000)
    await page.wait_for_timeout(600)
    await page.screenshot(path=f"{OUT}/{prefix}-2-radar.png", full_page=True)
    # Path tab
    await page.click("button[data-tab='path']")
    await page.click("#path-run")
    await page.wait_for_selector("#path-result .chain", timeout=15000)
    await page.wait_for_timeout(600)
    await page.screenshot(path=f"{OUT}/{prefix}-3-path.png", full_page=True)

async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch()
        page = await browser.new_page(viewport={"width": 1280, "height": 900})
        page.on("console", lambda m: print("CONSOLE", m.type, m.text) if m.type in ("error", "warning") else None)
        page.on("pageerror", lambda e: print("PAGEERROR", e))
        await shoot(page, "http://localhost:8901/", "live")
        print("live mode screenshots done")
        await shoot(page, "http://localhost:8902/", "static")
        print("static mode screenshots done")
        await browser.close()

asyncio.run(main())

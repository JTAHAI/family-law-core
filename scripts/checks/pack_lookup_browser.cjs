// Run against the isolated, unpacked candidate launched by qualify_packaged_lookup.
const fs = require("node:fs");
const path = require("node:path");

async function check() {
  const [playwrightPath, origin, output, packId, citation] = process.argv.slice(2);
  const { chromium } = require(playwrightPath);
  const browser = await chromium.launch({
    channel: "msedge", headless: true, args: ["--disable-background-networking", "--no-first-run"],
  });
  try {
    const page = await browser.newPage({ viewport: { width: 1280, height: 850 } });
    await page.route("**/*", route =>
      new URL(route.request().url()).origin === origin ? route.continue() : route.abort()
    );
    await page.goto(origin + "/workbench");
    const launcher = page.getByRole("button", { name: "State pack", exact: true });
    await launcher.focus();
    await page.keyboard.press("Enter");
    const dialog = page.getByRole("dialog", { name: "Jurisdiction packs" });
    await dialog.waitFor({ state: "visible" });
    const matter = dialog.getByLabel("Matter safe ID");
    if (!await matter.evaluate(input => input === document.activeElement)) {
      throw Error("State pack dialog failed to focus the matter field");
    }
    await matter.fill("synthetic_browser");
    await dialog.getByLabel("Verified pack ID").fill(packId);
    const activation = page.waitForResponse(response => response.url().endsWith("/activate"));
    await dialog.getByRole("button", { name: "Select verified pack" }).click();
    if ((await activation).status() !== 200) throw Error("Browser pack activation failed");
    await dialog.getByRole("checkbox").check();
    await page.keyboard.press("Escape");
    await dialog.waitFor({ state: "hidden" });
    const enabled = page.getByRole("button", { name: "State pack lookup on", exact: true });
    if (!await enabled.evaluate(button => button === document.activeElement)) {
      throw Error("Closing the dialog failed to restore keyboard focus");
    }
    const stream = page.waitForResponse(response => response.url().endsWith("/ask/stream"));
    await page.locator("#question").fill(citation);
    await page.locator("#ask-button").click();
    const response = await stream;
    const body = await response.text();
    if (response.status() !== 200 || !body.includes("selected_pack_source_lookup") || !body.includes(citation)) {
      throw Error("Selected-pack result missing from browser chat");
    }
    await page.getByText("Located local source snapshots for review.", { exact: false }).first().waitFor();
    fs.writeFileSync(path.join(output, "browser-result.json"), JSON.stringify({
      engine: "Microsoft Edge", version: browser.version(), result: "pass",
      keyboard_open: true, dialog_name: true, initial_focus: true, escape_returns_focus: true,
      activation_status: 200, scoped_chat_status: 200,
    }, null, 2) + "\n");
  } finally {
    await browser.close();
  }
}
check().catch(error => { console.error(error); process.exitCode = 1; });

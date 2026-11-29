const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require(process.env.PW_PACKAGE);

async function main() {
  const [origin, output, state] = process.argv.slice(2);
  assert.match(origin, /^http:\/\/127\.0\.0\.1:\d+$/);
  assert(["US-ME", "US-NH"].includes(state));
  const browser = await chromium.launch({
    channel: "msedge",
    headless: true,
    args: ["--disable-background-networking", "--force-renderer-accessibility"],
  });
  const report = { browser: browser.version(), checks: [] };
  try {
    for (const width of [1280, 640, 400]) {
      const page = await browser.newPage({
        viewport: { width, height: 768 },
        forcedColors: "active",
        reducedMotion: "reduce",
      });
      const result = { width, externalRequests: [], pageErrors: [] };
      report.checks.push(result);
      try {
        page.on("pageerror", error => result.pageErrors.push(String(error)));
        await page.route("**/*", route => {
          const url = new URL(route.request().url());
          if (url.origin === origin || ["data:", "blob:"].includes(url.protocol)) {
            return route.continue();
          }
          result.externalRequests.push(url.origin);
          return route.abort();
        });
        const response = await page.goto(origin + "/workbench");
        assert(response.ok());
        const skip = page.getByRole("link", { name: "Skip to the family justice workbench" });
        await page.keyboard.press("Tab");
        result.keyboardReachesSkip = await skip.evaluate(node => document.activeElement === node);
        assert(result.keyboardReachesSkip, "The first Tab did not reach the skip link");
        await page.keyboard.press("Enter");
        result.skipFocus = await page.locator("#main-workbench")
          .evaluate(node => document.activeElement === node);
        result.mainLandmarks = await page.getByRole("main").count();
        const composer = page.getByRole("textbox", { name: "Question", exact: true });
        await composer.focus();
        const cdp = await page.context().newCDPSession(page);
        await cdp.send("Accessibility.enable");
        const { root } = await cdp.send("DOM.getDocument");
        const { nodeId } = await cdp.send("DOM.querySelector", { nodeId: root.nodeId, selector: "#question" });
        const { nodes } = await cdp.send("Accessibility.getPartialAXTree", { nodeId, fetchRelatives: false });
        result.composerAccessibilityRole = nodes[0]?.role?.value;
        result.composerAccessibilityName = nodes[0]?.name?.value;
        result.namedComposerInAccessibilityTree = nodes[0]?.ignored === false &&
          result.composerAccessibilityRole === "textbox" && /^question$/i.test(result.composerAccessibilityName);
        await page.keyboard.type("Fictional accessibility fixture");
        result.composerEditable = await composer.inputValue() === "Fictional accessibility fixture";
        const trigger = state === "US-ME"
          ? composer : page.getByRole("button", { name: "State pack", exact: true });
        await trigger.focus();
        await page.keyboard.press(state === "US-ME" ? "Control+k" : "Enter");
        const dialog = page.getByRole("dialog", {
          name: state === "US-ME" ? "Move through the workbench" : "Jurisdiction packs",
        });
        await dialog.waitFor({ timeout: 12000 });
        const surface = await dialog.elementHandle();
        result.dialogElement = await surface.evaluate(node => node.localName);
        try {
          await page.waitForFunction(node => node.contains(document.activeElement), surface, { timeout: 12000 });
        } finally {
          result.initialFocusElement = await page.evaluate(() => ({
            tag: document.activeElement?.localName,
            id: document.activeElement?.id,
          }));
          await surface.dispose();
        }
        Object.assign(result, await dialog.evaluate(node => ({
          initialFocusInside: node.contains(document.activeElement),
          dialogWidth: Math.round(node.getBoundingClientRect().width),
          dialogOverflow: node.scrollWidth - node.clientWidth,
          pageOverflow: document.documentElement.scrollWidth - innerWidth,
          forcedColors: matchMedia("(forced-colors: active)").matches,
          reducedMotion: matchMedia("(prefers-reduced-motion: reduce)").matches,
        })));
        await page.keyboard.press("Escape");
        result.focusReturned = await trigger.evaluate(node => node === document.activeElement);
      } catch (error) {
        result.error = String(error);
      } finally {
        await page.close();
      }
      result.passed = !result.error && result.keyboardReachesSkip && result.skipFocus &&
        result.mainLandmarks === 1 && result.namedComposerInAccessibilityTree && result.composerEditable &&
        result.initialFocusInside && result.dialogWidth <= width && result.dialogOverflow <= 1 &&
        result.pageOverflow <= 1 && result.focusReturned && result.forcedColors && result.reducedMotion &&
        result.externalRequests.length === 0 && result.pageErrors.length === 0;
    }
    report.passed = report.checks.length === 3 && report.checks.every(result => result.passed);
  } finally {
    await browser.close();
    fs.writeFileSync(path.join(output, "browser.json"), JSON.stringify(report, null, 2), { flag: "wx" });
  }
  if (!report.passed) process.exitCode = 1;
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});

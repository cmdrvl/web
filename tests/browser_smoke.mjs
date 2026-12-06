import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { promisify } from "node:util";

const exec = promisify(execFile);
const nets = new Map();
const files = new Map([
  ["/cmdrvl-web.inline.js", ["cmdrvl-web.inline.js", "text/javascript"]],
  ["/cmdrvl_web.js", ["cmdrvl_web.js", "text/javascript"]],
  ["/cmdrvl_web_bg.wasm", ["cmdrvl_web_bg.wasm", "application/wasm"]],
  ["/slim/cmdrvl_web.js", ["slim/cmdrvl_web.js", "text/javascript"]],
  ["/slim/cmdrvl_web_bg.wasm", ["slim/cmdrvl_web_bg.wasm", "application/wasm"]],
]);

const server = createServer(async (req, res) => {
  const path = new URL(req.url, "http://127.0.0.1").pathname;
  nets.set(path, (nets.get(path) ?? 0) + 1);
  if (path === "/inline" || path === "/external" || path === "/slim") {
    const inline = path === "/inline";
    res.writeHead(200, {
      "Content-Type": "text/html",
      "Content-Security-Policy": "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src " +
        (inline ? "'none'" : "'self'"),
    });
    res.end('<!doctype html><body>WAIT<script type="module" src="' + path + '.js"></script>');
  } else if (path === "/slim.js") {
    res.writeHead(200, { "Content-Type": "text/javascript" });
    res.end('import init, * as slim from "/slim/cmdrvl_web.js";\n' +
      'await init();\n' +
      'const tools = JSON.parse(slim.engine_info()).tools;\n' +
      'const tar = slim.pack_seal_tar(JSON.stringify([{path:"source.csv",text:"value\\n42\\n"}]), "2026-12-04T00:00:00Z");\n' +
      'const ok = tools.includes("pack") && JSON.parse(slim.pack_verify_tar(tar)).outcome === "OK" && slim.coverage_evaluate_json === undefined;\n' +
      'document.body.textContent = ok ? "WASM_SMOKE_PASS" : "WASM_SMOKE_FAIL";');
  } else if (path === "/inline.js" || path === "/external.js") {
    const inline = path === "/inline.js";
    const imports = inline
      ? 'import { initInline as init, coverage_evaluate_json, profile_inspect_bytes, pack_seal_tar, pack_verify_tar, sha256_hex, shape_evaluate, rvl_compare } from "/cmdrvl-web.inline.js";'
      : 'import init, { coverage_evaluate_json, profile_inspect_bytes, pack_seal_tar, pack_verify_tar, sha256_hex, shape_evaluate, rvl_compare } from "/cmdrvl_web.js";';
    res.writeHead(200, { "Content-Type": "text/javascript" });
    res.end(imports + "\n" +
      'await init();\n' +
      'const tar = pack_seal_tar(JSON.stringify([{path:"source.csv",text:"value\\n42\\n"}]), "2026-12-04T00:00:00Z");\n' +
      'const csv = new TextEncoder().encode("entity,amount\\na,3\\n");\n' +
      'const spec = JSON.stringify({schema_version:1,spec_id:"smoke",claim_type:"exact_sum",columns:{key:"entity",weight:"amount"},thresholds:{universe:{complete_min:1,partial_min:0.5,over_coverage_max:1.005}}});\n' +
      'const coverage = JSON.parse(coverage_evaluate_json(csv, spec, undefined, JSON.stringify({declared_total:"4"})));\n' +
      'const profile = JSON.parse(profile_inspect_bytes(csv, false));\n' +
      'const changed = new TextEncoder().encode("entity,amount\\na,4\\n");\n' +
      'const shape = JSON.parse(shape_evaluate(csv, changed));\n' +
      'const rvl = JSON.parse(rvl_compare(csv, changed, JSON.stringify({key:"entity", explicit:true})));\n' +
      'const ok = sha256_hex(new Uint8Array()) === "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" && ' +
      'JSON.parse(pack_verify_tar(tar)).outcome === "OK" && ' +
      'JSON.parse(pack_verify_tar(new Uint8Array())).outcome === "REFUSAL" && ' +
      'coverage.outcome === "PARTIAL" && coverage.metrics.universe.mass_coverage_ratio === 0.75 && ' +
      'shape.outcome === "COMPATIBLE" && rvl.outcome === "REAL_CHANGE" && rvl.contributors[0].delta === 1 && ' +
      'profile.row_count === 1 && profile.columns.every(column => !("name" in column));\n' +
      'document.body.textContent = ok ? "WASM_SMOKE_PASS" : "WASM_SMOKE_FAIL " + JSON.stringify({coverage:coverage.outcome,refusal:coverage.refusal,profile:profile.row_count});');
  } else if (files.has(path)) {
    const [filename, type] = files.get(path);
    try {
      const bytes = await readFile("dist/package/" + filename);
      res.writeHead(200, { "Content-Type": type });
      res.end(bytes);
    } catch {
      res.writeHead(500).end();
    }
  } else {
    res.writeHead(404).end();
  }
});

await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
try {
  const root = "http://127.0.0.1:" + server.address().port;
  for (const [path, ordinaryFetches, slimFetches] of [["/inline", 0, 0], ["/external", 1, 0], ["/slim", 0, 1]]) {
    nets.clear();
    const { stdout, stderr } = await exec(process.env.CHROME_BIN ?? "google-chrome", [
      "--headless", "--no-sandbox", "--disable-gpu", "--disable-background-networking",
      "--virtual-time-budget=12000", "--dump-dom", root + path,
    ], { timeout: 30_000 });
    assert.match(stdout, /<body>WASM_SMOKE_PASS<\/body>/, stderr + "\n" + stdout);
    assert.equal(nets.get("/cmdrvl_web_bg.wasm") ?? 0, ordinaryFetches);
    assert.equal(nets.get("/slim/cmdrvl_web_bg.wasm") ?? 0, slimFetches);
    console.log(path + " Chromium smoke passed, wasm asset requests: " + (ordinaryFetches + slimFetches));
  }
} finally {
  server.close();
}

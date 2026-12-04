import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";

const output = "dist/package";
const glue = await readFile("pkg/cmdrvl_web.js", "utf8");
const types = await readFile("pkg/cmdrvl_web.d.ts", "utf8");
const wasm = await readFile("pkg/cmdrvl_web_bg.wasm");
const generated = JSON.parse(await readFile("pkg/package.json", "utf8"));
const inline = glue + "\n" + [
  "export function initInline() {",
  "  const module = Uint8Array.from(atob(" + JSON.stringify(wasm.toString("base64")) + "), value => value.charCodeAt(0));",
  "  return initSync({ module });",
  "}",
  "",
].join("\n");

await mkdir(output, { recursive: true });
await Promise.all([
  copyFile("pkg/cmdrvl_web.js", output + "/cmdrvl_web.js"),
  copyFile("pkg/cmdrvl_web.d.ts", output + "/cmdrvl_web.d.ts"),
  copyFile("pkg/cmdrvl_web_bg.wasm", output + "/cmdrvl_web_bg.wasm"),
  copyFile("pkg/cmdrvl_web_bg.wasm.d.ts", output + "/cmdrvl_web_bg.wasm.d.ts"),
  copyFile("README.md", output + "/README.md"),
  copyFile("LICENSE", output + "/LICENSE"),
  writeFile("dist/cmdrvl-web.inline.js", inline),
  writeFile(output + "/cmdrvl-web.inline.js", inline),
  writeFile(output + "/cmdrvl-web.inline.d.ts", types + "\nexport function initInline(): InitOutput;\n"),
  writeFile(output + "/package.json", JSON.stringify({
    name: "@cmdrvl/web",
    version: generated.version,
    description: generated.description,
    type: "module",
    license: "MIT",
    repository: { type: "git", url: "git+https://github.com/cmdrvl/web.git" },
    main: "./cmdrvl_web.js",
    types: "./cmdrvl_web.d.ts",
    exports: {
      ".": { types: "./cmdrvl_web.d.ts", import: "./cmdrvl_web.js" },
      "./inline": { types: "./cmdrvl-web.inline.d.ts", import: "./cmdrvl-web.inline.js" },
      "./cmdrvl_web_bg.wasm": "./cmdrvl_web_bg.wasm",
    },
    files: [
      "cmdrvl_web.js",
      "cmdrvl_web.d.ts",
      "cmdrvl_web_bg.wasm",
      "cmdrvl_web_bg.wasm.d.ts",
      "cmdrvl-web.inline.js",
      "cmdrvl-web.inline.d.ts",
    ],
  }, null, 2) + "\n"),
]);

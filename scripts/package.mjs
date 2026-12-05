import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";

const output = "dist/package";
const wasmFiles = ["cmdrvl_web.js", "cmdrvl_web.d.ts", "cmdrvl_web_bg.wasm", "cmdrvl_web_bg.wasm.d.ts"];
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

await mkdir(output + "/slim", { recursive: true });
await Promise.all([
  ...wasmFiles.flatMap(file => [
    copyFile("pkg/" + file, output + "/" + file),
    copyFile("pkg-slim/" + file, output + "/slim/" + file),
  ]),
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
      "./slim": { types: "./slim/cmdrvl_web.d.ts", import: "./slim/cmdrvl_web.js" },
      "./cmdrvl_web_bg.wasm": "./cmdrvl_web_bg.wasm",
    },
    files: [
      ...wasmFiles,
      ...wasmFiles.map(file => "slim/" + file),
      "cmdrvl-web.inline.js",
      "cmdrvl-web.inline.d.ts",
    ],
  }, null, 2) + "\n"),
]);

// Builds every tool in tools/*.ts into dist/tools/<name>.js, a single plain-JS script for the psychoscript VM.
//
//   1. lint:      AST rules that keep tool code inside what the VM runs and what keeps suspend/resume safe
//   2. typecheck: tsc --noEmit with the strict tsconfig
//   3. bundle:    esbuild, one IIFE per tool exposing `__leary_tool`
//
// Then `cargo run -- check dist/tools` compiles each bundle in the real VM and asks it to describe itself.
// Run with: node scripts/build.ts

import { execFileSync } from "node:child_process"
import { mkdirSync, readFileSync, readdirSync, rmSync } from "node:fs"
import { basename, dirname, join, relative, resolve, sep } from "node:path"
import * as esbuild from "esbuild"
import ts from "typescript"

const root = resolve(import.meta.dirname, "..")
const toolsDir = join(root, "tools")
const outDir = join(root, "dist", "tools")
/** Generated from src/caps.rs (`just codegen`): the only tool file that may call `Host`. */
const capabilitiesFile = join(toolsDir, "services", "capabilities.ts")

// ---------------------------------------------------------------------------------------------------------------------
// Lint

/** Globals a tool must not touch: they don't exist in the VM, bypass the driver, or break determinism of effects. */
const BANNED_IDENTIFIERS: Record<string, string> = {
  globalThis: "the VM has no globalThis",
  eval: "the VM has no eval",
  Function: "the VM has no Function constructor",
  Proxy: "the VM has no Proxy",
  Reflect: "the VM has no Reflect",
  Promise: "tools never hold promises: yield* an Effect so the driver runs effects one at a time",
  setTimeout: "the VM has no timers",
  setInterval: "the VM has no timers",
  queueMicrotask: "the VM has no queueMicrotask",
  WeakRef: "the VM has no WeakRef",
  DataView: "the VM has no DataView",
  console: "tools have no log channel: return data, or fail with a typed error",
}

interface Problem {
  file: string
  line: number
  col: number
  message: string
}

/** Reports a problem at a node, or at a character offset for things that aren't nodes (comments). */
type Report = (at: ts.Node | number, message: string) => void

/** Escape hatches that hide type errors. Banned everywhere: in tools, the SDK and the build scripts. */
function lintEscapeHatches(sf: ts.SourceFile, report: Report): void {
  // Only comments can be directives, and TypeScript matches them case-insensitively.
  const scanner = ts.createScanner(ts.ScriptTarget.ES2022, false, ts.LanguageVariant.Standard, sf.getFullText())
  for (let kind = scanner.scan(); kind !== ts.SyntaxKind.EndOfFileToken; kind = scanner.scan()) {
    if (kind !== ts.SyntaxKind.SingleLineCommentTrivia && kind !== ts.SyntaxKind.MultiLineCommentTrivia) continue
    const m = /@ts-(ignore|nocheck|expect-error)\b/i.exec(scanner.getTokenText())
    if (m) report(scanner.getTokenStart() + m.index, `${m[0]} hides type errors: fix the types instead`)
  }
  const visit = (node: ts.Node): void => {
    if (node.kind === ts.SyntaxKind.AnyKeyword) report(node, "`any` turns off checking: use `unknown` and narrow it")
    ts.forEachChild(node, visit)
  }
  visit(sf)
}

/** Rules for tool code: what the VM runs, what keeps suspend/resume safe, and no way around the type system. */
function lintTool(sf: ts.SourceFile, report: Report): void {
  const visit = (node: ts.Node): void => {
    // Type assertions and non-null assertions let a tool lie to the checker; narrow with checks instead.
    if (ts.isAsExpression(node) || ts.isTypeAssertionExpression(node)) {
      const isConst = ts.isTypeReferenceNode(node.type) && node.type.typeName.getText(sf) === "const"
      if (!isConst) report(node, "type assertions aren't allowed in tools: narrow with a check, or fix the types")
    }
    if (ts.isNonNullExpression(node)) report(node, "non-null `!` isn't allowed in tools: check for undefined")

    // Failures are typed values: `return yield* new MyError(...)`. A throw is an untyped defect, and catching
    // would swallow host failures the driver reports.
    if (ts.isThrowStatement(node)) report(node, "throw isn't allowed in tools: `return yield* new SomeError(...)`")
    if (ts.isTryStatement(node)) report(node, "try/catch isn't allowed in tools: failures are typed Effect errors")

    // async/await: tools are generators; the driver owns every await.
    if (ts.canHaveModifiers(node) && ts.getModifiers(node)?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword)) {
      report(node, "async functions aren't allowed in tools: use a generator and yield* Effects")
    }
    if (ts.isAwaitExpression(node)) report(node, "await isn't allowed in tools: yield* an Effect instead")

    // A bare `yield x` hands the driver a raw value; tools always delegate with `yield*`.
    if (ts.isYieldExpression(node) && !node.asteriskToken) report(node, "use `yield*` (delegate), not `yield`")

    // Private names and Symbol() don't exist in the VM.
    if (ts.isPrivateIdentifier(node)) report(node, "#private members aren't supported by the VM: use `private`")
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "Symbol") {
      report(node, "Symbol() isn't supported by the VM")
    }
    if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "Symbol") {
      if (node.name.text === "for") report(node, "Symbol.for isn't supported by the VM")
    }

    // `new` only works on classes in the VM.
    if (ts.isFunctionDeclaration(node) || ts.isFunctionExpression(node)) {
      const body = node.body?.getText(sf) ?? ""
      if (/\bthis\b/.test(body) && !node.asteriskToken) {
        report(node, "functions that use `this` look like constructors; the VM only constructs classes")
      }
    }

    // Capabilities are reached only through the generated wrappers, whose types come from the host's declaration.
    // Any mention counts (an import, an alias, a property), so the name can't be smuggled in.
    if (ts.isIdentifier(node) && node.text === "Host" && sf.fileName !== capabilitiesFile) {
      report(node, "Host is reserved for the generated wrappers: import them from tools/services/capabilities.ts")
    }
    // A specifier may also name it as a string (`import { "Host" as H }`), which isn't an identifier.
    if ((ts.isImportSpecifier(node) || ts.isExportSpecifier(node)) && sf.fileName !== capabilitiesFile) {
      const source = node.propertyName ?? node.name
      if (ts.isStringLiteral(source) && source.text === "Host") {
        report(node, "Host is reserved for the generated wrappers: import them from tools/services/capabilities.ts")
      }
    }

    if (ts.isIdentifier(node)) {
      const name = node.text
      const parent = node.parent
      const isPropertyName =
        (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
        (ts.isPropertyAssignment(parent) && parent.name === node) ||
        ts.isMethodDeclaration(parent) ||
        ts.isPropertyDeclaration(parent) ||
        ts.isPropertySignature(parent)
      if (!isPropertyName) {
        if (name.startsWith("__leary")) report(node, "host internals are reserved for the SDK driver")
        const why = BANNED_IDENTIFIERS[name]
        if (why !== undefined) report(node, `${name}: ${why}`)
      }
    }

    // Imports: only the SDK and other files under tools/.
    // Re-exports count: `export ... from "x"` pulls code in just like an import.
    if (
      (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
      node.moduleSpecifier !== undefined &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      const spec = node.moduleSpecifier.text
      const target = resolve(dirname(sf.fileName), spec)
      const insideTools = (spec.startsWith("./") || spec.startsWith("../")) && target.startsWith(toolsDir + sep)
      // A namespace (`import * as sdk`, `export *`) would reach `Host` by a string key, past the check above.
      const whole = ts.isImportDeclaration(node)
        ? node.importClause?.namedBindings !== undefined && ts.isNamespaceImport(node.importClause.namedBindings)
        : node.exportClause === undefined || ts.isNamespaceExport(node.exportClause)
      if (spec === "@learyhq/sdk" && whole) report(node, "import the SDK by name, not as a namespace")
      if (spec !== "@learyhq/sdk" && !insideTools) {
        report(node, `"${spec}": tools may import only @learyhq/sdk and files under tools/ (which the tool lint covers)`)
      }
    }
    if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      report(node, "dynamic import() isn't supported by the VM")
    }

    ts.forEachChild(node, visit)
  }
  visit(sf)
}

function lint(file: string, rules: "tool" | "escape-hatches"): Problem[] {
  const text = readFileSync(file, "utf8")
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS)
  const problems: Problem[] = []
  const report: Report = (at, message) => {
    const pos = typeof at === "number" ? at : at.getStart(sf)
    const { line, character } = sf.getLineAndCharacterOfPosition(pos)
    problems.push({ file: relative(root, file), line: line + 1, col: character + 1, message })
  }
  lintEscapeHatches(sf, report)
  if (rules === "tool") lintTool(sf, report)
  return problems
}

function toolSources(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name)
    if (entry.isDirectory()) out.push(...toolSources(path))
    else if (entry.name.endsWith(".ts")) out.push(path)
  }
  return out
}

// ---------------------------------------------------------------------------------------------------------------------
// Build

const allSources = toolSources(toolsDir)
const otherSources = [...toolSources(join(root, "sdk")), ...toolSources(join(root, "scripts"))]
const problems = [
  ...allSources.flatMap((f) => lint(f, "tool")),
  ...otherSources.flatMap((f) => lint(f, "escape-hatches")),
]
if (problems.length > 0) {
  for (const p of problems) console.error(`${p.file}:${p.line}:${p.col}  ${p.message}`)
  console.error(`\nlint: ${problems.length} problem(s)`)
  process.exit(1)
}
console.log(`lint: ${allSources.length + otherSources.length} file(s) ok`)

try {
  const tsc = join(root, "node_modules", ".bin", "tsc")
  execFileSync(tsc, ["-p", root], { stdio: "inherit" })
  execFileSync(tsc, ["-p", join(root, "scripts")], { stdio: "inherit" })
} catch {
  console.error("\ntypecheck: failed")
  process.exit(1)
}
console.log("typecheck: ok")

// Entry points: tools/*.ts at the top level (subdirectories hold shared services).
const entries = readdirSync(toolsDir)
  .filter((f) => f.endsWith(".ts"))
  .map((f) => join(toolsDir, f))

rmSync(outDir, { recursive: true, force: true })
mkdirSync(outDir, { recursive: true })
for (const entry of entries) {
  const name = basename(entry, ".ts")
  await esbuild.build({
    entryPoints: [entry],
    outfile: join(outDir, `${name}.js`),
    bundle: true,
    format: "iife",
    globalName: "__leary_tool",
    platform: "neutral",
    target: "es2022",
    alias: { "@learyhq/sdk": join(root, "sdk", "index.ts") },
    legalComments: "none",
    logLevel: "warning",
  })
}
console.log(`bundle: ${entries.length} tool(s) -> ${relative(root, outDir)}/`)

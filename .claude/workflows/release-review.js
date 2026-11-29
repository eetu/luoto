export const meta = {
  name: 'release-review',
  description: 'Review a release branch against its base in five areas, each finding verified by a skeptic',
  whenToUse:
    'Before opening or merging a release PR (packaging/README.md). args: { base: "main", areas: ["coverage", ...] }',
  phases: [
    { title: 'Review', detail: 'one Fable reviewer per area, on the diff and the code around it' },
    { title: 'Verify', detail: 'one Fable skeptic per finding, refuting by default' },
  ],
}

const base = (typeof args === 'string' ? args : args?.base) || 'main'
const only = Array.isArray(args?.areas) ? args.areas : null

const FINDINGS = {
  type: 'object',
  properties: {
    findings: {
      type: 'array',
      items: {
        type: 'object',
        properties: {
          severity: { type: 'string', enum: ['high', 'medium', 'low'] },
          file: { type: 'string' },
          line: { type: 'integer' },
          title: { type: 'string' },
          scenario: { type: 'string', description: 'concrete input or state, then the wrong outcome' },
          fix: { type: 'string' },
          test: { type: 'string', description: 'the test that would have caught it, and in which harness' },
        },
        required: ['severity', 'file', 'title', 'scenario', 'fix', 'test'],
      },
    },
    sound: { type: 'string', description: 'what in this area you checked and found sound, briefly' },
  },
  required: ['findings', 'sound'],
}

const VERDICT = {
  type: 'object',
  properties: {
    real: { type: 'boolean' },
    why: { type: 'string' },
  },
  required: ['real', 'why'],
}

const HARNESSES = `The test harnesses, and what each is for:
- unit tests beside the code (cargo test --workspace), the frontend's (yarn test) and Playwright (just test-ui; just review-ui for layout corner cases)
- property tests (proptest): the relay simulator (source, Check and receiver joined in memory, frames lost, reordered, cut) and the gate policy invariants (a denied request makes no upstream DNS or TCP, a credential reaches only its own host and port)
- docs as tests (cli/src/doc_tests.rs): every TOML block in the docs loads as the file it shows, every luoto command in them parses
- the CLI harness (cli/tests/cli.rs): the built binary against a stub runtime; 80 columns, errors naming their fix, text and --json alike, files that load again
- upgrade fixtures (cli/tests/fixtures/upgrade/<version>/): env files each release wrote, loaded, upgraded twice the same way, saved
- integration (just it): gate and vault spawned against wiremock
- e2e (just e2e): real envs in the luoto-dev instance on a runtime`

const AREAS = [
  {
    key: 'boundary',
    paths: 'gate/ vault/ shared/src/ tools/src/ cli/src/{compile,secrets,servers,shares,liverelay,trust,credentials,sync,rules}.rs',
    focus: `The security boundary (SECURITY.md is the threat model). Secrets never touch disk or argv and never reach the sandbox; a credential goes only to its own host, port, methods and paths; a denied request causes no upstream DNS, TCP or SNI; redirects pass only as Policy.redirects permits; nothing from the sandbox (requests, luoto.toml, relay frames, archive entries) widens access or writes outside where it may; the relay reads nothing through a link and the receiver writes nothing through one.`,
  },
  {
    key: 'lifecycle',
    paths: 'cli/src/{env,format,config,project,autopull,base,workspace,repos,transfer,archive,used,prune,watch,commands,setup}.rs',
    focus: `An env's life and its files. Every config file a released version wrote loads, upgrades the same way twice and saves (format.rs MIGRATIONS, notes said once); nothing the user wrote is lost on up, down, pull, export, import, prune or rm; an older env's state, volumes and containers work after the upgrade or are told how to; the watcher, recover and stop agree on what a pull did; what a command says matches what it did.`,
  },
  {
    key: 'platforms',
    paths: 'cli/src/{runtime,machine,tunlink,hostdial,disk,names,ssh,notify}.rs tools/ image/ Containerfile',
    focus: `Runtimes and platforms. Podman (luoto's VM on macOS and Windows), Docker and Apple's container each get what they need (runtime.rs is the only caller of a runtime binary); gVisor quirks; Windows paths (backslashes, \\\\?\\ prefixes, TOML basic strings); Linux-only code behind cfg; an exec's output read as it comes; nothing waits on a VM to read what another sent.`,
  },
  {
    key: 'conventions',
    paths: 'docs/ README.md SECURITY.md CHANGELOG.md CLAUDE.md tools/assets/AGENTS.md cli/src/{main,prompt,wizard,style,progress,text}.rs',
    focus: `What people read against what the code does. Each user-visible change has its CHANGELOG entry under its version, breaking ones first; docs, guides, --help and the agents briefing describe the final behaviour (flags, defaults, file keys, paths); CLAUDE.md's rules (CLI grammar: 80 columns, errors with the fixing command and -e, questions least-privileged first, one summary after a write, say a thing once) hold in the new code; ROADMAP.md lists nothing that is done.`,
  },
  {
    key: 'coverage',
    paths: 'the whole diff, and the tests it changed or should have',
    focus: `Test coverage of what this release changed. For each behaviour the diff adds or changes, find the test that pins it; report each that has none, or whose test would still pass with the behaviour broken (asserts too little, a stub that hides it, a sleep that races). Check the release's upgrade fixtures exist (a folder for the last released version, with the files it wrote for each new or changed key), every new TOML key or command appears in a doc the docs tests read, and every new command runs in the CLI harness. Name the harness each missing test belongs in, preferring the cheapest that would catch it.\n\n${HARNESSES}`,
  },
].filter((a) => !only || only.includes(a.key))

if (!AREAS.length) {
  throw new Error(`no area named in ${JSON.stringify(only)}; areas: boundary, lifecycle, platforms, conventions, coverage`)
}

function review(a) {
  return `You review luoto's release branch (HEAD) against ${base}, in one area: ${a.key}.

${a.focus}

Start from \`git diff ${base}...HEAD --stat\`, then read the diff for ${a.paths} and the code around each change (callers, the types it reads, the tests beside it). Report defects this branch adds or makes worse; a pre-existing one only when the branch now relies on it. Each finding: the file and line, a concrete scenario (the input or state, then the wrong outcome), the fix, and the test that would have caught it. Severity: high for a boundary breach, data loss or a broken upgrade; medium for a wrong result someone will hit; low for the rest. No style notes, nothing speculative: if you cannot name the scenario, leave it out. Do not edit any file.

${a.key === 'coverage' ? '' : HARNESSES}`
}

function verify(f, a) {
  return `A reviewer of luoto's release branch (HEAD, against ${base}) reports, in the ${a.key} area:

${f.title}
${f.file}${f.line ? `:${f.line}` : ''} (${f.severity})
Scenario: ${f.scenario}
Fix proposed: ${f.fix}

Try to refute it. Read the code at HEAD (not only the diff): follow the scenario's input through every caller and check whether something earlier already prevents it, whether the code path is reachable, and whether the claimed outcome really follows. Run a test or a small check if that settles it. Answer real=false unless you can trace the scenario to the wrong outcome; say in "why" what settled it, with file:line. Do not edit any file.`
}

const RANK = { high: 0, medium: 1, low: 2 }

const results = await pipeline(
  AREAS,
  (a) => agent(review(a), { label: `review:${a.key}`, phase: 'Review', model: 'fable', schema: FINDINGS }),
  (r, a) => {
    if (!r) return null
    log(`${a.key}: ${r.findings.length} to verify`)
    return parallel(
      r.findings.map((f, i) => () =>
        agent(verify(f, a), { label: `verify:${a.key}:${i + 1}`, phase: 'Verify', model: 'fable', schema: VERDICT })
          .then((v) => ({ ...f, area: a.key, verdict: v })),
      ),
    ).then((checked) => ({ area: a.key, sound: r.sound, checked: checked.filter(Boolean) }))
  },
)

const done = results.filter(Boolean)
const missing = AREAS.map((a) => a.key).filter((k) => !done.some((d) => d.area === k))
const checked = done.flatMap((d) => d.checked)
const confirmed = checked
  .filter((f) => f.verdict?.real)
  .sort((x, y) => RANK[x.severity] - RANK[y.severity])
const refuted = checked.filter((f) => !f.verdict?.real)

log(`${confirmed.length} confirmed, ${refuted.length} refuted${missing.length ? `; no result from ${missing.join(', ')}` : ''}`)

return {
  base,
  confirmed,
  refuted: refuted.map((f) => ({ area: f.area, title: f.title, file: f.file, why: f.verdict?.why })),
  sound: Object.fromEntries(done.map((d) => [d.area, d.sound])),
  missing,
}

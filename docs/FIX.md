# `wardlatch fix`

Phase 5 of docs/COVERAGE-EXPANSION-PLAN.md, approved by the owner on 9 Dec 2026 ("yes to wardlatch fix") and built from
14 Dec 2026 ("start with the fixes"; "if any changes need to be made given the situation and how we have built up
wardlatch since that day now is the time to think and execute"). The first design was challenged by an independent
review before any code ran; its findings are folded in below. This file is the promise the code is held to
(test/fix-plan-1.1.0.test.mjs, test/fix-cli-1.1.0.test.mjs) and changes in the same PR as the code.

## The promise

- `npx wardlatch@latest` (the scan) is unchanged: it changes nothing. It never imports lib/fix.mjs or lib/fixcli.mjs.
- `npx wardlatch@latest fix` is a separate command:
  1. it runs the scan's own lockfile checks (this same Wardlatch, `--json`, a child process), on the folder it is run in
     or the `--paths` given, never on the scan's default walk of every project folder;
  2. it prints the whole plan before asking anything: each finding, the incidents behind it, and either the exact
     command it would run or why it will not run one;
  3. it runs a command only when the person types back what it installs (`vite@8.3.7`), read from `/dev/tty`, at an
     interactive terminal. Anything else, or the end of input, is a no. There is no option, variable or file that
     answers for anyone;
  4. it runs nothing when a variable set by CI or a coding agent is present (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`,
     `BUILDKITE`, `JENKINS_URL`, `TF_BUILD`, `TEAMCITY_VERSION`, `CODEBUILD_BUILD_ID`, `CLAUDECODE`,
     `CLAUDE_CODE_ENTRYPOINT`, `GEMINI_CLI`, `CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED`). This is a filter
     for known callers, not proof of a person: unsetting a variable gets past it;
  5. afterwards it scans again, with every lockfile incident (an update fetches new code: what it brought in is
     reported), and says **fixed in the lockfile** only when the new scan reads the finding SAFE *and* the lockfile pins
     the planned version, once, from `https://registry.npmjs.org/`, with a sha512 integrity hash.
- `wardlatch fix --json` prints the plan and runs nothing: for agents and CI, which apply it, or not, themselves.

What a terminal confirmation is and is not: it keeps out CI, pipes, and agents that set their usual variables. It does
not prove a person is there: a program that builds its own terminal (`script`, `expect`, a pty) can type the answer.
The defence against that is what the command is allowed to do, below, not the prompt.

## What it runs, and only when

`npm install <name>@<target> --ignore-scripts --registry=https://registry.npmjs.org/ [--save-exact] [--save-dev]
--prefix <project>`, run as `node <npm-cli.js> …` from `/` (as every program Wardlatch starts is), acting on the
project through `--prefix` (measured below), through lib/run.mjs like every other program Wardlatch runs, when every
one of these holds:

- the lockfile is `package-lock.json` or `npm-shrinkwrap.json`, lockfileVersion 2 or 3, with a `package.json` beside it
  (npm, given `--prefix` on a folder without one, creates one there: measured);
- the package is in it once, at `node_modules/<name>`, at one version, and is a direct dependency of the root (not a
  workspace's, not only something else's);
- its spec in package.json is an exact version or a caret one (npm saves `~8.3.6`, `*`, `>=4`, `8.3.x` and the like as
  `^8.3.7`: measured), it is not also a peer dependency, and it has no `overrides` entry;
- every entry in the lockfile (but links and bundled ones) comes from `https://registry.npmjs.org/` with a sha512
  integrity hash: npm installs each entry from the source the lockfile names, whatever `--registry` says, so one entry
  from another host, a git repository or a file would be fetched by the update. After the run, every entry npm changed
  is held to the same rule before anything is called fixed;
- the folder has one npm lockfile, not both `npm-shrinkwrap.json` and `package-lock.json`, and the home folder is not
  inside the project (its `.npmrc` would be the project's);
- no `.npmrc` sits in the project folder or any folder above it up to, not including, the home folder (anywhere outside
  the home folder: up to `/`). A project `.npmrc` can choose the registry, the git program and the shell npm uses;
- the target is reached by stepping to each holding range's fixed version (its `install`, where the fixed version was
  never published to npm: Vite 8.2.5 → 8.2.6) until no lockfile incident's range holds it; it is on no malicious-package
  list; and it is on the same release line (same major; same minor below 1.0.0). A new major is printed, not run;
- npm and node are each found on a PATH with every relative entry and every entry inside a `node_modules` folder
  removed, each outside the project and every folder given to `--paths` (compared by real path: a direnv `PATH_add`
  of the repository's own tools folder is refused), npm resolving to its own `npm-cli.js` at version 8 or later (read
  from its package.json, not run). npm runs under that node, not the one Wardlatch was started with (npx started in a
  project can use the project's own);
- not on Windows, where the plan is printed only;
- the project folder is a folder the person owns, and Wardlatch is not running as root.

npm gets an environment of `PATH` (cleaned as above), `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `LANG`, `LC_ALL`, `TERM` and
the proxy and CA variables (`NODE_EXTRA_CA_CERTS`, `NODE_USE_SYSTEM_CA`, `SSL_CERT_FILE`, `SSL_CERT_DIR`): no `NODE_OPTIONS` (it can load code into npm) and no `npm_*` variable (npx sets its own, and
whoever started Wardlatch could set the registry or git through them). The person's own `~/.npmrc` is still read: it is
theirs.

Everything else is printed with the reason it is not run: yarn and pnpm lockfiles, workspaces, transitive and nested
copies, several versions in one lockfile, Bun, malicious packages (removal is the project's decision), non-lockfile
findings, a new release line, and every case above that does not hold.

## What "fixed in the lockfile" does not say

A dev server or app started before the update runs the old code until it is restarted; global installs, npx's cache,
containers and other projects are not touched; install scripts were not run (it names the updated packages that have
them, and the `npm rebuild` to run if the project needs them); and an update does not undo what happened while the hole
was open. The command prints this after every run that changed something, with each incident's own advice (for Vite:
treat a machine whose dev server was reachable as compromised, and rotate the keys and tokens it could read).

## Measured with npm 11.20.0 (14 Dec 2026)

- `npm install vite@8.3.7 --ignore-scripts --registry=… --save-exact --save-dev --prefix <dir>` from another folder:
  vite stays in devDependencies as exactly `8.3.7`, only `node_modules/vite` changes in the lockfile (`dev: true` kept),
  node_modules is installed in `<dir>`, nothing is written in the folder it was run from.
- The lockfile entry afterwards: `resolved` `https://registry.npmjs.org/vite/-/vite-8.3.7.tgz`, a sha512 `integrity`.
- An optionalDependency stays one; a devDependency stays one even without `--save-dev`.
- `npm` on PATH here is a link to `lib/node_modules/npm/bin/npm-cli.js`.
- Through a pseudo-terminal (`expect`, with the agent variables removed by hand, which is the bypass the filter
  above cannot stop): one project, and two projects asked in turn, each answered `vite@8.3.7`: each FIXED IN THE
  LOCKFILE, one changed entry each. With `CLAUDECODE` left set: nothing run, the project untouched, exit 1.

## Exit codes

The scan's order: 1 if anything is still EXPOSED after the run (declined, printed, not run, or not fixed), else 2 if
anything could not be tested (in the new scan, or a wrong option, or a scan that could not be run), else 0.
`fix --json`: 1 when the plan has items, 2 when nothing is EXPOSED but something could not be tested or the scan failed,
0 when there is nothing to fix.

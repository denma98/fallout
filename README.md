# fallout

**When a GitHub Action is compromised: which of our workflow runs executed it, and what do we rotate?**

Tags move. In a tag hijack, every workflow says `@v45` before, during and after
the attack, so searching workflow files can't tell which runs were hit. The
runner does log the commit each reference resolved to:

    Download action repository 'tj-actions/changed-files@v45' (SHA:0e58ed86…)

fallout reads that line from every job log in an organisation. It also catches
actions pulled in by composite actions, which the workflow file never names.

fallout only reads from GitHub. It never re-runs, cancels or changes anything.

## Usage

```
go install github.com/denma98/fallout/cmd/fallout@latest
export GITHUB_TOKEN=…      # read access to Actions, contents and metadata

fallout scan --org my-org --action tj-actions/changed-files \
  --bad-sha 0e58ed8671d6b60d0890c21b07f8835ace038e67 \
  --since 2025-03-14 --until 2025-03-15 -o report.md
```

| Exit code | Meaning |
|---|---|
| 0 | Not exposed: every job log in the window was read |
| 1 | Exposed or suspected |
| 2 | Error |
| 3 | **Inconclusive**: nothing found, but some logs, runs or repositories could not be examined, or there were no jobs |

## Verdicts

| Verdict | Evidence |
|---|---|
| executed | The log shows a malicious commit being downloaded |
| suspected | The action ran, but the log has no commit, or no `--bad-sha` was given |
| unknown | The log has expired, is incomplete, or can't be read. Never counted as clean |
| other-sha | The action ran at a commit not on your list |
| clean | The log is complete and the action isn't in it |

Every run attempt is checked, including runs created up to 30 days earlier that
were re-run in the window. Evidence is kept in SQLite (`--db`), so it survives
GitHub's log retention and an interrupted scan can resume.

## Rotation checklist

For each affected job, fallout reads the workflow file at that run's commit and
lists what the job could reach: secrets, the cloud roles it signs in to, and
the `GITHUB_TOKEN` permissions the runner logged. The runner never logs
`id-token`, so that one comes from the workflow file. P1 items are confirmed
executions involving public repositories (whose logs are public), cloud roles,
jobs given every secret, or secrets with powerful-looking names.

## Limitations

- Checked against real GitHub in one small [lab](lab/README.md) (15 runs, one
  repository, hosted runners). Large organisations, GitHub Enterprise Server and
  self-hosted runners are untested.
- Secrets used inside a called reusable workflow are not read; the calling job
  is reported.
- For `pull_request` runs, GitHub runs a merge commit; the workflow is read at
  the head commit, which can differ.
- Actions nested in *local* composite actions are downloaded mid-job. Those log
  lines are used, but marked for checking, since a step could print the same text.
- A job that can't be matched to the workflow file gets the union of all its jobs' secrets.
- `docker://` images and actions fetched by scripts are not covered.

## Development

    go test ./...

## License

[MIT](LICENSE)

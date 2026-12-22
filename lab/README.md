# Tag-hijack lab

Reproduces a tj-actions-style tag hijack in a GitHub organisation you own, then
checks that fallout finds exactly the affected runs. The "hijacked" version of
the action only prints a line. The only secret is a fake one.

## What it creates

Three **public** repositories in the organisation:

| Repository | Contents |
|---|---|
| `fallout-lab-action` | The action. Tag `v1` is the one that moves |
| `fallout-lab-wrapper` | A composite action that uses it |
| `fallout-lab-app` | Five workflows and a secret, `LAB_FAKE_TOKEN` |

`setup` stops if any of them already exists. The lab changes nothing else.

## Before you start

1. Create a free organisation used only for this: <https://github.com/organizations/plan>.
2. Install the GitHub CLI: `winget install --id GitHub.cli`, then open a new terminal.
3. Sign in, with permission to add workflow files: `gh auth login --web --scopes workflow`.

## Run it

From the root of this repository:

```
go run ./lab -org YOUR-ORG setup
go run ./lab -org YOUR-ORG run
go run ./lab -org YOUR-ORG verify
```

`run` starts all five workflows three times: before the hijack, while `v1`
points to the hijacked commit, and after `v1` is restored. It waits for each
round to finish before moving the tag, and puts the tag back if a round fails.
If you interrupt it, the tag may stay moved; running `run` again starts over
and restores it at the end.

## Expected result

| Workflow | How it uses the action | Before | Hijacked | Restored |
|---|---|---|---|---|
| direct | `@v1` | original | **executed** | original |
| nested | through `fallout-lab-wrapper` | original | **executed** | original |
| local | through a composite action in the same repository | original | **executed** | original |
| pinned | by commit SHA | original | original | original |
| unrelated | not at all | clean | clean | clean |

`verify` runs fallout and passes only if it reports those 3 runs out of 15 and
nothing else, and reads the token permissions, secret source and secret name
correctly. It saves a real job log as `lab/out/sample-job.log`, which shows
whether the log format fallout expects is right.

## Clean up

Delete the three repositories, or the whole organisation, from their Settings
pages on GitHub.

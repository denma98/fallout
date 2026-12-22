package workflow

import (
	"reflect"
	"testing"
)

const wf = `
on: push
permissions: read-all
env: {GLOBAL: "${{ secrets.GLOBAL_KEY }}"}
jobs:
  build:
    strategy: {matrix: {os: [a, b]}}
    steps:
      - uses: tj-actions/changed-files@v45
      - run: echo "the secrets.NOT_AN_EXPRESSION file"
        env: {T: "${{ secrets.npm_token || secrets['OTHER'] }}", G: "${{ secrets.GITHUB_TOKEN }}"}
  deploy:
    name: Deploy to ${{ matrix.env }}
    environment: {name: prod}
    permissions: {id-token: write, contents: read}
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with: {role-to-assume: "arn:aws:iam::111122223333:role/deploy"}
  dump:
    steps: [{run: 'echo "${{ toJSON(secrets) }}"'}]
  shared:
    uses: org/repo/.github/workflows/x.yml@main
    secrets: inherit
`

func TestReach(t *testing.T) {
	f, err := Parse([]byte(wf))
	if err != nil {
		t.Fatal(err)
	}
	r := f.Reach("build (a)")
	if r.JobID != "build" || r.AllSecrets || !reflect.DeepEqual(r.Secrets, []string{"GLOBAL_KEY", "NPM_TOKEN", "OTHER"}) || r.Permissions["all"] != "read" {
		t.Errorf("build: %+v", r)
	}
	r = f.Reach("Deploy to eu")
	if r.JobID != "deploy" || r.Environment != "prod" || r.Permissions["id-token"] != "write" || len(r.Roles) != 1 || r.Roles[0].ID != "arn:aws:iam::111122223333:role/deploy" {
		t.Errorf("deploy: %+v", r)
	}
	if r = f.Reach("dump"); !r.AllSecrets {
		t.Errorf("toJSON(secrets): %+v", r)
	}
	if r = f.Reach("shared / inner"); !r.AllSecrets || r.Reusable == "" || r.JobID != "shared" {
		t.Errorf("reusable: %+v", r)
	}
	if r = f.Reach("no such job"); !r.Unmatched || len(r.Secrets) != 3 || len(r.Roles) != 1 {
		t.Errorf("an unidentified job must get the union: %+v", r)
	}
	if !f.Uses("tj-actions/changed-files") || f.Uses("tj-actions/changed") {
		t.Error("Uses")
	}
	if _, err := Parse([]byte("a: b")); err == nil {
		t.Error("a file without jobs must be an error")
	}
}

// Package store keeps scan evidence in SQLite, so it outlives GitHub's log
// retention and an interrupted scan can resume.
package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/denma98/fallout/internal/joblog"
	"github.com/denma98/fallout/internal/workflow"
	_ "modernc.org/sqlite" // pure Go driver
)

const schema = `
CREATE TABLE IF NOT EXISTS jobs(
  repo TEXT, id INTEGER, run_id INTEGER, attempt INTEGER, name TEXT, conclusion TEXT, url TEXT,
  started TEXT, completed TEXT, visibility TEXT, workflow TEXT, event TEXT, branch TEXT, head_sha TEXT,
  log_error TEXT, permissions TEXT, secret_source TEXT, reach TEXT, reach_error TEXT,
  PRIMARY KEY(repo, id));
CREATE TABLE IF NOT EXISTS downloads(
  repo TEXT, job_id INTEGER, action TEXT, uses TEXT, ref TEXT, sha TEXT, in_setup INTEGER);
CREATE INDEX IF NOT EXISTS downloads_job ON downloads(repo, job_id);
CREATE INDEX IF NOT EXISTS downloads_action ON downloads(action, sha);`

// Job is a job with everything learned about it.
type Job struct {
	Repo, Visibility, Workflow, Event, Branch, HeadSHA string
	ID, RunID                                          int64
	Attempt                                            int
	Name, Conclusion, URL                              string
	Started, Completed                                 time.Time
	// LogError is why the log proves nothing; empty when it was read.
	LogError     string
	Permissions  map[string]string
	SecretSource string
	Downloads    []joblog.Download
	Reach        *workflow.Reach
	ReachError   string
}

// DB is the evidence store.
type DB struct{ sql *sql.DB }

// Open opens or creates a store.
func Open(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite has one writer; this serialises workers
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &DB{db}, nil
}

// Close closes the store.
func (d *DB) Close() error { return d.sql.Close() }

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// Put saves a job, replacing what was known.
func (d *DB) Put(j *Job) error {
	tx, err := d.sql.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	perms, _ := json.Marshal(j.Permissions)
	reach, _ := json.Marshal(j.Reach)
	if _, err := tx.Exec(`INSERT OR REPLACE INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		j.Repo, j.ID, j.RunID, j.Attempt, j.Name, j.Conclusion, j.URL, ts(j.Started), ts(j.Completed), j.Visibility, j.Workflow, j.Event, j.Branch, j.HeadSHA,
		j.LogError, string(perms), j.SecretSource, string(reach), j.ReachError); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM downloads WHERE repo=? AND job_id=?`, j.Repo, j.ID); err != nil {
		return err
	}
	for _, x := range j.Downloads {
		if _, err := tx.Exec(`INSERT INTO downloads VALUES(?,?,?,?,?,?,?)`, j.Repo, j.ID, x.Action, x.Uses, x.Ref, x.SHA, x.InSetup); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Get returns a stored job, or nil.
func (d *DB) Get(repo string, id int64) (*Job, error) {
	j := &Job{Repo: repo, ID: id}
	var st, co, perms, reach string
	err := d.sql.QueryRow(`SELECT run_id,attempt,name,conclusion,url,started,completed,visibility,workflow,event,branch,head_sha,log_error,permissions,secret_source,reach,reach_error FROM jobs WHERE repo=? AND id=?`, repo, id).
		Scan(&j.RunID, &j.Attempt, &j.Name, &j.Conclusion, &j.URL, &st, &co, &j.Visibility, &j.Workflow, &j.Event, &j.Branch, &j.HeadSHA, &j.LogError, &perms, &j.SecretSource, &reach, &j.ReachError)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	j.Started, _ = time.Parse(time.RFC3339, st)
	j.Completed, _ = time.Parse(time.RFC3339, co)
	json.Unmarshal([]byte(perms), &j.Permissions)
	json.Unmarshal([]byte(reach), &j.Reach)
	rows, err := d.sql.Query(`SELECT action,uses,ref,sha,in_setup FROM downloads WHERE repo=? AND job_id=? ORDER BY rowid`, repo, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var x joblog.Download
		if err := rows.Scan(&x.Action, &x.Uses, &x.Ref, &x.SHA, &x.InSetup); err != nil {
			return nil, err
		}
		j.Downloads = append(j.Downloads, x)
	}
	return j, rows.Err()
}

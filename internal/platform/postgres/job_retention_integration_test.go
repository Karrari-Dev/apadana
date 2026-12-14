package postgres

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/panel/identity"
)

func TestRetainJobsDropsOnlyFinishedJobsPastTheWindow(t *testing.T) {
	pool, ctx := database(t)
	ids, err := identity.NewStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	phc := "$argon2id$v=19$m=65536,t=3,p=4$" + base64.RawStdEncoding.EncodeToString(make([]byte, 16)) + "$" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	owner, err := ids.Setup(ctx, "JobOwner", phc, [32]byte{41, 7}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-JobRetention - time.Hour)
	fresh := time.Now().Add(-time.Hour)
	rows := []struct {
		sql  string
		at   time.Time
		kept bool
	}{
		{`INSERT INTO user_bulk_jobs(id,owner_id,session_hash,action,status,target_ids,created_at,completed_at) VALUES (gen_random_uuid(),$2,decode(repeat('ab',32),'hex'),'enable','completed','{}',$1,$1)`, old, false},
		{`INSERT INTO user_bulk_jobs(id,owner_id,session_hash,action,status,target_ids,created_at,completed_at) VALUES (gen_random_uuid(),$2,decode(repeat('ab',32),'hex'),'enable','completed','{}',$1,$1)`, fresh, true},
		{`INSERT INTO user_bulk_jobs(id,owner_id,session_hash,action,status,target_ids,created_at) VALUES (gen_random_uuid(),$2,decode(repeat('ab',32),'hex'),'enable','running','{}',$1)`, old, true},
		{`INSERT INTO panel_backup_jobs(id,owner_id,job_type,status,created_at,completed_at) VALUES (gen_random_uuid(),$2,'create','failed',$1,$1)`, old, false},
		{`INSERT INTO panel_backup_jobs(id,owner_id,job_type,status,created_at) VALUES (gen_random_uuid(),$2,'restore','pending',$1)`, old, true},
		{`INSERT INTO reseller_jobs(id,reseller_id,username,status,target_count,processed_count,created_at,completed_at) VALUES (gen_random_uuid(),7,'R','completed',0,0,$1,$1)`, old, false},
		{`INSERT INTO reseller_jobs(id,reseller_id,username,status,target_count,processed_count,created_at,completed_at) VALUES (gen_random_uuid(),7,'R','failed',0,0,$1,$1)`, fresh, true},
		{`INSERT INTO node_jobs(id,kind,status,created_at,updated_at) VALUES (gen_random_uuid(),'provision','success',$1,$1)`, old, false},
		{`INSERT INTO node_jobs(id,kind,status,created_at,updated_at) VALUES (gen_random_uuid(),'provision','running',$1,$1)`, old, true},
	}
	want := 0
	for _, row := range rows {
		args := []any{row.at}
		if strings.Contains(row.sql, "$2") {
			args = append(args, owner.ID)
		}
		if _, err := pool.Exec(ctx, row.sql, args...); err != nil {
			t.Fatal(err)
		}
		if row.kept {
			want++
		}
	}
	removed, err := RetainJobs(ctx, pool, time.Now())
	if err != nil || removed != int64(len(rows)-want) {
		t.Fatal("retention removed the wrong rows", removed, err)
	}
	var left int
	if err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM user_bulk_jobs)+(SELECT count(*) FROM panel_backup_jobs)+(SELECT count(*) FROM reseller_jobs)+(SELECT count(*) FROM node_jobs)`).Scan(&left); err != nil || left != want {
		t.Fatal("unfinished or recent jobs were removed", left, err)
	}
	if removed, err = RetainJobs(ctx, pool, time.Now()); err != nil || removed != 0 {
		t.Fatal("a second pass removed more", removed, err)
	}
}

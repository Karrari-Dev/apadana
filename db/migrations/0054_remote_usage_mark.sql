ALTER TABLE remote_usage
    ADD COLUMN upload_mark bigint NOT NULL DEFAULT 0,
    ADD COLUMN download_mark bigint NOT NULL DEFAULT 0;

UPDATE remote_usage SET upload_mark = upload_bytes, download_mark = download_bytes;

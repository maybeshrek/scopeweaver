package db

// LZ4 TOAST compression for llm_records (pentest fork addition, #26).
//
// The LLM request/response logs are the largest text columns in the database.
// PostgreSQL 14+ can compress TOAST-able columns with lz4 (much faster than the
// default pglz, similar ratio); setting it on the four payload columns shrinks
// new rows without a schema change. The ALTER is best-effort: older servers or
// builds without lz4 reject it and fariness is unaffected.
const llmRecordsCompressSQL = `
ALTER TABLE llm_records ALTER COLUMN request_body SET COMPRESSION lz4;
ALTER TABLE llm_records ALTER COLUMN response_body SET COMPRESSION lz4;
ALTER TABLE llm_records ALTER COLUMN raw_request SET COMPRESSION lz4;
ALTER TABLE llm_records ALTER COLUMN raw_response SET COMPRESSION lz4;
`

// EnableLLMRecordsCompression applies LZ4 TOAST compression to the llm_records
// payload columns. Returns an error on servers that do not support the syntax.
func (d *DB) EnableLLMRecordsCompression() error {
	_, err := d.Exec(llmRecordsCompressSQL)
	return err
}

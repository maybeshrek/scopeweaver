package db

// DB returns the underlying database handle for an exploration store. Nil-safe:
// a nil store (catalog shell / outside-task ToolSet) yields nil.
func (s *ExplorationStore) DB() *DB {
	if s == nil {
		return nil
	}
	return s.db
}

// DB returns the underlying database handle for an asset store (nil-safe).
func (s *AssetStore) DB() *DB {
	if s == nil {
		return nil
	}
	return s.db
}

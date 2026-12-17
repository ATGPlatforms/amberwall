package store

import (
	"context"
	"fmt"
	"strings"
)

// RawDumpForTest concatenates every column of every table into one string.
// "no secret reached the database" is otherwise asserted column by column,
// which is the version that quietly rots as columns are added.
//
// It lives in a regular file rather than in an _test.go one because the tests
// that need it are in other packages — internal/takeover asserts that the
// admin password the user typed never reached any column — and a method
// defined in a test file is compiled only into its own package's test binary.
// It only reads: it writes nothing, changes nothing, and is never called in
// production.
func (s *Store) RawDumpForTest(ctx context.Context) (string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return "", err
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return "", err
		}
		tables = append(tables, name)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", err
	}
	var out strings.Builder
	for _, table := range tables {
		r, err := s.db.QueryContext(ctx, `SELECT * FROM "`+table+`"`)
		if err != nil {
			return "", err
		}
		cols, err := r.Columns()
		if err != nil {
			r.Close()
			return "", err
		}
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := r.Scan(ptrs...); err != nil {
				r.Close()
				return "", err
			}
			for i, v := range vals {
				fmt.Fprintf(&out, "%s.%s=%v\n", table, cols[i], v)
			}
		}
		r.Close()
		if err := r.Err(); err != nil {
			return "", err
		}
	}
	return out.String(), nil
}

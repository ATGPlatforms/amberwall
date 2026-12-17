package store

import (
	"context"
	"database/sql"
	"errors"
)

// Group is a host-side device label (M1 design §9.3: added table; renders
// nothing to the router in M1).
type Group struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Icon string `json:"icon"`
}

// GroupsRepo stores groups.
type GroupsRepo struct {
	db *sql.DB
}

// Create adds a group (names are unique).
func (r GroupsRepo) Create(ctx context.Context, name, icon string) (Group, error) {
	res, err := r.db.ExecContext(ctx, `INSERT INTO groups (name, icon) VALUES (?, ?)`, name, icon)
	if err != nil {
		return Group{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Group{}, err
	}
	return Group{ID: id, Name: name, Icon: icon}, nil
}

// Get returns the group with id (a review fix: API handlers need this to 404
// on an unknown id rather than silently no-op the mutation and fabricate a
// success response — Update/Delete themselves stay unconditional).
func (r GroupsRepo) Get(ctx context.Context, id int64) (Group, bool, error) {
	var g Group
	err := r.db.QueryRowContext(ctx, `SELECT id, name, icon FROM groups WHERE id = ?`, id).Scan(&g.ID, &g.Name, &g.Icon)
	if errors.Is(err, sql.ErrNoRows) {
		return Group{}, false, nil
	}
	if err != nil {
		return Group{}, false, err
	}
	return g, true, nil
}

// List returns all groups ordered by name.
func (r GroupsRepo) List(ctx context.Context) ([]Group, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id, name, icon FROM groups ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Group
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.ID, &g.Name, &g.Icon); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// Update renames/re-icons a group.
func (r GroupsRepo) Update(ctx context.Context, id int64, name, icon string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE groups SET name = ?, icon = ? WHERE id = ?`, name, icon, id)
	return err
}

// Delete removes a group and detaches its devices.
func (r GroupsRepo) Delete(ctx context.Context, id int64) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE devices SET group_id = NULL WHERE group_id = ?`, id); err != nil {
		return err
	}
	_, err := r.db.ExecContext(ctx, `DELETE FROM groups WHERE id = ?`, id)
	return err
}

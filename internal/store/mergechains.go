package store

import (
	"context"
	"database/sql"
)

// mergeChainMaxDepth bounds how far the walk below follows merged_into. A
// household's chain is a handful of manual merges, so this is orders of
// magnitude past anything a person builds by hand; it exists for the shape
// nobody builds deliberately and Merge cannot build at all — a CYCLE. Every
// row in a cycle has a merged_into, so no row ever satisfies the walk's
// terminal filter, and without a bound the walk never terminates: Open gates
// on this function's error and the daemon's context carries no deadline, so
// one corrupted row would hang every start for ever. Bounded, a cycle is
// simply left untouched — the database stays as broken as it was and the
// daemon starts, which is honest and better than either hanging or failing.
const mergeChainMaxDepth = 1000

// chainExistsSQL asks the one question both halves of the repair ask: is
// there a row that points at a row which itself points somewhere? Before the
// update that is the whole definition of a chain, and one existence check
// answers whether there is anything to do at all; after it, the same
// question asks whether anything is left.
const chainExistsSQL = `
SELECT EXISTS (
    SELECT 1 FROM devices a
    JOIN devices b ON a.merged_into = b.id
    WHERE b.merged_into IS NOT NULL
)`

// flattenMergeChains rewrites every alias to point at its true root, so that
// Aliases answers one level because the DATA says so and not only because the
// write path refuses to build a chain.
//
// It runs from Open, right after migrate(), for the reason reencryptV2 runs
// there: a migration is only a SQL string, and this needs to report how many
// rows it moved. Running on every Open rather than once at a version boundary
// is deliberate — it repairs a chain however it arrived, not only the ones
// that predate Merge's guard.
//
// The walk is bounded rather than merely long — see mergeChainMaxDepth — and
// that bound is what stops a cyclic merged_into graph hanging Open. Nothing
// in a cycle has a root, so a cycle is left exactly as it is — and said out
// loud by Open, which is what the second return is for.
//
// Depth is not assumed. Being a merge TARGET never set your own merged_into,
// so the pre-guard code let a household build A2 -> A -> S -> X one manual
// merge at a time. The recursive term walks to whichever row has no
// merged_into of its own, which is the only device a household thinks it has.
//
// It reports two things, and they are not the same thing: how many rows it
// MOVED, and whether a chain is still standing afterwards that it could not
// resolve. The second is asked by construction — the existence check runs
// again after the update — rather than inferred from the first, and that
// difference is not cosmetic. A count is one number for the whole database,
// so a cycle beside an ordinary resolvable chain moved that chain's row and
// reported nothing, which is the exact silence this report exists to end.
//
// Residue has two known causes and the caller's warning names both: a cycle
// of merged_into rows, which no pass can resolve, and a chain longer than
// mergeChainMaxDepth, which one pass walks only part of the way along and a
// later pass continues. Either way the devices still hidden are invisible to
// every pause, bedtime and rule scope until somebody repairs them by hand.
func flattenMergeChains(ctx context.Context, db *sql.DB) (moved int64, unresolved bool, err error) {
	// The ordinary database has no chain and must pay almost nothing.
	var hasChain bool
	if err := db.QueryRowContext(ctx, chainExistsSQL).Scan(&hasChain); err != nil {
		return 0, false, err
	}
	if !hasChain {
		return 0, false, nil
	}
	res, err := db.ExecContext(ctx, `
WITH RECURSIVE walk(orig, cur, depth) AS (
    SELECT id, merged_into, 1 FROM devices WHERE merged_into IS NOT NULL
    UNION ALL
    SELECT walk.orig, d.merged_into, walk.depth + 1
    FROM walk JOIN devices d ON d.id = walk.cur
    WHERE d.merged_into IS NOT NULL AND walk.depth < ?
),
flat(orig, root) AS (
    SELECT orig, cur FROM walk
    WHERE cur NOT IN (SELECT id FROM devices WHERE merged_into IS NOT NULL)
)
UPDATE devices
SET merged_into = (SELECT root FROM flat WHERE flat.orig = devices.id)
WHERE id IN (SELECT orig FROM flat)
  AND merged_into <> (SELECT root FROM flat WHERE flat.orig = devices.id)`, mergeChainMaxDepth)
	if err != nil {
		return 0, false, err
	}
	moved, err = res.RowsAffected()
	if err != nil {
		return 0, false, err
	}
	// And what is left standing is residue, whatever else the database held:
	// a chain this pass could not walk to a root. Asking the same existence
	// question again is what makes the answer complete rather than a guess
	// from a row count.
	if err := db.QueryRowContext(ctx, chainExistsSQL).Scan(&unresolved); err != nil {
		return moved, false, err
	}
	return moved, unresolved, nil
}

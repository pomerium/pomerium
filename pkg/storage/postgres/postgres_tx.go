package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type readWriteTransaction struct {
	querier
}

func withReadWriteTransaction(ctx context.Context, p *pgxpool.Pool, fn func(tx readWriteTransaction) error) error {
	return pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
		return fn(readWriteTransaction{tx})
	})
}

type readWriteTransactionForRecordChanges struct {
	querier
}

// withReadWriteTransactionForRecordChanges starts a transaction that modifies
// the record changes table. The record changes table is locked so that version
// numbers are visible in the order they were assigned. (Without the lock it was
// possible for two writers, A and B, to come in at the same time, for A to
// receive version 100, B to receive version 101, but for B to be written first
// resulting in consumers missing A's commit) The lock is taken before
// anything else to avoid deadlocks.
func withReadWriteTransactionForRecordChanges(ctx context.Context, p *pgxpool.Pool, fn func(tx readWriteTransactionForRecordChanges) error) error {
	return withReadWriteTransaction(ctx, p, func(tx readWriteTransaction) error {
		_, err := tx.Exec(ctx, `LOCK TABLE `+schemaName+`.`+recordChangesTableName+` IN EXCLUSIVE MODE`)
		if err != nil {
			return fmt.Errorf("postgres: failed to lock record changes table: %w", err)
		}
		return fn(readWriteTransactionForRecordChanges(tx))
	})
}

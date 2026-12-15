package db

import (
	"context"
	"database/sql"
	"encoding/json"
)

// FindingExportService is a saved manual export destination, independent of notifications.
type FindingExportService struct {
	ID     int64           `json:"id"`
	Name   string          `json:"name"`
	Config json.RawMessage `json:"config"`
}

func scanFindingExportService(row interface{ Scan(...any) error }) (*FindingExportService, error) {
	var service FindingExportService
	if err := row.Scan(&service.ID, &service.Name, &service.Config); err != nil {
		return nil, err
	}
	config, err := openSecret(colFindingExportConfig, string(service.Config))
	service.Config = json.RawMessage(config)
	return &service, err
}

func (d *DB) ListFindingExportServices(ctx context.Context) ([]*FindingExportService, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, name, config FROM finding_export_services ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingExportService{}
	for rows.Next() {
		service, err := scanFindingExportService(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, service)
	}
	return out, rows.Err()
}

func (d *DB) FindingExportServiceByID(ctx context.Context, id int64) (*FindingExportService, error) {
	return scanFindingExportService(d.QueryRowContext(ctx, `SELECT id, name, config FROM finding_export_services WHERE id=$1`, id))
}

func (d *DB) SaveFindingExportService(ctx context.Context, service *FindingExportService) (int64, error) {
	config, err := sealSecret(colFindingExportConfig, string(service.Config))
	if err != nil {
		return 0, err
	}
	var id int64
	if service.ID == 0 {
		err = d.QueryRowContext(ctx, `INSERT INTO finding_export_services(name, config) VALUES($1,$2) RETURNING id`, service.Name, config).Scan(&id)
	} else {
		err = d.QueryRowContext(ctx, `UPDATE finding_export_services SET name=$2, config=$3 WHERE id=$1 RETURNING id`, service.ID, service.Name, config).Scan(&id)
	}
	return id, err
}

func (d *DB) DeleteFindingExportService(ctx context.Context, id int64) error {
	result, err := d.ExecContext(ctx, `DELETE FROM finding_export_services WHERE id=$1`, id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err == nil && rows == 0 {
		return sql.ErrNoRows
	}
	return err
}

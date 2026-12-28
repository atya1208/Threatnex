import type { ReactNode } from "react";
import { EmptyState } from "./StateViews";

export interface DataTableColumn<T> {
  key: string;
  header: string;
  render: (row: T) => ReactNode;
}

interface DataTableProps<T extends { id: string }> {
  columns: ReadonlyArray<DataTableColumn<T>>;
  rows: ReadonlyArray<T>;
  emptyTitle?: string;
  emptyDescription?: string;
  ariaLabel?: string;
}

export function DataTable<T extends { id: string }>({
  columns,
  rows,
  emptyTitle = "No records found",
  emptyDescription = "Adjust filters or ingest new intelligence to populate this table.",
  ariaLabel = "Data table",
}: DataTableProps<T>) {
  if (rows.length === 0) {
    return <EmptyState title={emptyTitle} description={emptyDescription} />;
  }
  return (
    <div style={{ overflowX: "auto" }}>
      <table
        aria-label={ariaLabel}
        style={{
          width: "100%",
          borderCollapse: "collapse",
          color: "var(--tnx-text-primary, #f8fafc)",
        }}
      >
        <thead>
          <tr>
            {columns.map((col) => (
              <th
                key={col.key}
                scope="col"
                style={{
                  textAlign: "left",
                  padding: "0.55rem 0.65rem",
                  borderBottom: "1px solid var(--tnx-border-default, #334155)",
                  fontSize: "0.78rem",
                  color: "var(--tnx-text-muted, #94a3b8)",
                }}
              >
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.id}>
              {columns.map((col) => (
                <td
                  key={col.key}
                  style={{
                    padding: "0.55rem 0.65rem",
                    borderBottom: "1px solid var(--tnx-border-subtle, #1e293b)",
                    fontSize: "0.85rem",
                  }}
                >
                  {col.render(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

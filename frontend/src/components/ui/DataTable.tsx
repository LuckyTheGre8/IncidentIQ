import type { ReactNode } from "react";
import { StateNotice } from "./StateNotice";

export interface ColumnDef<T> {
  key: string;
  header: string;
  render: (row: T) => ReactNode;
}

export function DataTable<T>({
  caption,
  columns,
  rows,
  rowKey,
  loading = false,
  emptyTitle = "No records found",
  emptyMessage = "No matching items were returned by the API.",
}: {
  caption: string;
  columns: Array<ColumnDef<T>>;
  rows: T[];
  rowKey: (row: T) => string;
  loading?: boolean;
  emptyTitle?: string;
  emptyMessage?: string;
}) {
  if (loading) {
    return (
      <StateNotice
        variant="loading"
        title="Loading..."
        message={`Fetching ${caption.toLowerCase()} from control plane.`}
      />
    );
  }

  if (rows.length === 0) {
    return (
      <StateNotice variant="empty" title={emptyTitle} message={emptyMessage} />
    );
  }

  return (
    <div style={{ overflowX: "auto" }}>
      <table
        style={{
          width: "100%",
          borderCollapse: "collapse",
          fontSize: "0.9rem",
        }}
      >
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr
            style={{
              borderBottom: "1px solid var(--iq-border)",
              textAlign: "left",
              color: "var(--iq-text-muted)",
            }}
          >
            {columns.map((col) => (
              <th
                key={col.key}
                scope="col"
                style={{ padding: "0.65rem 0.75rem", fontWeight: 600 }}
              >
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr
              key={rowKey(row)}
              style={{ borderBottom: "1px solid var(--iq-border)" }}
            >
              {columns.map((col) => (
                <td key={col.key} style={{ padding: "0.75rem" }}>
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

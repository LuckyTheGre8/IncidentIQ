export interface FilterOption {
  value: string;
  label: string;
}

export interface SelectFilter {
  id: string;
  label: string;
  value: string;
  options: FilterOption[];
  onChange: (value: string) => void;
}

export function FilterBar({
  searchId = "filter-search",
  searchLabel = "Search",
  searchPlaceholder = "Filter...",
  searchValue,
  onSearchChange,
  selects = [],
}: {
  searchId?: string;
  searchLabel?: string;
  searchPlaceholder?: string;
  searchValue: string;
  onSearchChange: (value: string) => void;
  selects?: SelectFilter[];
}) {
  return (
    <form
      role="search"
      onSubmit={(e) => e.preventDefault()}
      style={{
        display: "flex",
        flexWrap: "wrap",
        gap: "0.75rem",
        alignItems: "flex-end",
        marginBottom: "1rem",
      }}
    >
      <div style={{ flex: "1 1 220px" }}>
        <label
          htmlFor={searchId}
          style={{
            display: "block",
            fontSize: "0.8rem",
            color: "var(--iq-text-muted)",
            marginBottom: "0.3rem",
          }}
        >
          {searchLabel}
        </label>
        <input
          id={searchId}
          type="search"
          className="iq-input"
          value={searchValue}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder={searchPlaceholder}
        />
      </div>

      {selects.map((sel) => (
        <div key={sel.id} style={{ minWidth: "160px" }}>
          <label
            htmlFor={sel.id}
            style={{
              display: "block",
              fontSize: "0.8rem",
              color: "var(--iq-text-muted)",
              marginBottom: "0.3rem",
            }}
          >
            {sel.label}
          </label>
          <select
            id={sel.id}
            className="iq-select"
            value={sel.value}
            onChange={(e) => sel.onChange(e.target.value)}
          >
            {sel.options.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      ))}
    </form>
  );
}

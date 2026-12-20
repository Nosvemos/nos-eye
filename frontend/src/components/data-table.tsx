import {
  flexRender,
  getCoreRowModel,
  getFilteredRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type FilterFn,
  type SortingState,
} from "@tanstack/react-table";
import { ArrowDown, ArrowUp, ChevronsUpDown } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";

/** Every value in the row, nested ones too, but not the field names. */
function values(item: unknown, out: string[] = []): string[] {
  if (item === null || item === undefined) return out;
  if (typeof item === "object") {
    for (const value of Object.values(item as Record<string, unknown>)) values(value, out);
  } else {
    out.push(String(item));
  }
  return out;
}

const anyText: FilterFn<unknown> = (row, _column, value: string) => {
  const needle = value.trim().toLocaleLowerCase();
  if (!needle) return true;
  return values(row.original).join("\n").toLocaleLowerCase().includes(needle);
};

export function DataTable<T>({
  columns,
  data,
  filterLabel,
  toolbar,
  pageSize = 25,
  empty = "Nothing to show.",
  initialSort,
  rowClassName,
  narrowed = false,
}: {
  columns: ColumnDef<T, unknown>[];
  data: T[];
  filterLabel?: string;
  toolbar?: ReactNode;
  pageSize?: number;
  empty?: string;
  initialSort?: SortingState;
  rowClassName?: (row: T) => string | undefined;
  /** A filter in the toolbar is on, so an empty table means "no match". */
  narrowed?: boolean;
}) {
  const [sorting, setSorting] = useState<SortingState>(initialSort ?? []);
  const [filter, setFilter] = useState("");
  const table = useReactTable({
    data,
    columns,
    state: { sorting, globalFilter: filter },
    onSortingChange: setSorting,
    onGlobalFilterChange: setFilter,
    globalFilterFn: anyText as FilterFn<T>,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
    initialState: { pagination: { pageSize } },
    // The data is fetched again every few seconds during a scan; the reader
    // stays on the page they were reading.
    autoResetPageIndex: false,
  });
  const shown = table.getFilteredRowModel().rows.length;
  const page = table.getState().pagination.pageIndex;
  const pages = table.getPageCount();
  useEffect(() => {
    // Fewer rows than before: step back to the last page that still exists.
    if (page > 0 && page >= pages) table.setPageIndex(Math.max(0, pages - 1));
  }, [page, pages, table]);

  return (
    <div className="grid min-w-0 grid-cols-1 gap-3">
      {filterLabel || toolbar ? (
        <div className="flex flex-wrap items-center gap-2">
          {filterLabel ? (
            <Input
              aria-label={filterLabel}
              placeholder={filterLabel}
              value={filter}
              onChange={(event) => {
                setFilter(event.target.value);
                table.setPageIndex(0);
              }}
              className="h-8 w-full sm:w-72"
            />
          ) : null}
          {toolbar}
          <p className="ml-auto text-sm text-muted-foreground" aria-live="polite">
            {shown === data.length ? `${data.length.toLocaleString()} rows` : `${shown.toLocaleString()} of ${data.length.toLocaleString()} rows`}
          </p>
        </div>
      ) : null}
      <div className="min-w-0 rounded-lg border bg-card">
        <Table className="min-w-[44rem]">
          <TableHeader>
            {table.getHeaderGroups().map((group) => (
              <TableRow key={group.id} className="hover:bg-transparent">
                {group.headers.map((header) => {
                  const sorted = header.column.getIsSorted();
                  const canSort = header.column.getCanSort();
                  return (
                    <TableHead
                      key={header.id}
                      aria-sort={sorted === "asc" ? "ascending" : sorted === "desc" ? "descending" : undefined}
                    >
                      {header.isPlaceholder ? null : canSort ? (
                        <button
                          type="button"
                          onClick={header.column.getToggleSortingHandler()}
                          className="-mx-1 inline-flex items-center gap-1 rounded px-1 py-0.5 hover:text-foreground"
                        >
                          {flexRender(header.column.columnDef.header, header.getContext())}
                          {sorted === "asc" ? (
                            <ArrowUp aria-hidden className="size-3" />
                          ) : sorted === "desc" ? (
                            <ArrowDown aria-hidden className="size-3" />
                          ) : (
                            <ChevronsUpDown aria-hidden className="size-3 opacity-40" />
                          )}
                        </button>
                      ) : (
                        flexRender(header.column.columnDef.header, header.getContext())
                      )}
                    </TableHead>
                  );
                })}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody>
            {table.getRowModel().rows.length ? (
              table.getRowModel().rows.map((row) => (
                <TableRow key={row.id} className={cn(rowClassName?.(row.original))}>
                  {row.getVisibleCells().map((cell) => (
                    <TableCell key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</TableCell>
                  ))}
                </TableRow>
              ))
            ) : (
              <TableRow className="hover:bg-transparent">
                <TableCell colSpan={columns.length} className="py-8 text-center text-muted-foreground">
                  {filter || narrowed ? "No rows match the filter." : empty}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>
      {pages > 1 ? (
        <nav aria-label="Pages" className="flex items-center justify-end gap-2 text-sm">
          <span className="text-muted-foreground">
            Page {page + 1} of {pages}
          </span>
          <Button variant="outline" size="sm" onClick={() => table.previousPage()} disabled={!table.getCanPreviousPage()}>
            Previous
          </Button>
          <Button variant="outline" size="sm" onClick={() => table.nextPage()} disabled={!table.getCanNextPage()}>
            Next
          </Button>
        </nav>
      ) : null}
    </div>
  );
}

import { useEffect, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router";

import { PageHeader } from "@/components/layout";
import { PivotList } from "@/components/pivot-list";
import { Empty, ErrorState } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { query, type Pivot } from "@/lib/api";
import { typeName } from "@/lib/format";
import { useSession } from "@/lib/session";
import { useApi } from "@/lib/use-api";

const PLACEHOLDERS: Record<string, string> = {
  domain: "example.com",
  host: "www.example.com",
  ip: "192.0.2.10",
  asn: "AS64500",
  certificate: "SHA-256 fingerprint",
  email: "someone@example.com",
  username: "example_user",
  organization: "Example Org",
  url: "https://example.com/page",
};

export function PivotsPage() {
  const { session } = useSession();
  // The asked value lives in the address, so reloading or going back keeps it.
  const [params, setParams] = useSearchParams();
  const askedKind = params.get("kind");
  const askedValue = params.get("value")?.trim();
  const asked = askedKind && askedValue ? { kind: askedKind, value: askedValue } : null;
  const [kind, setKind] = useState(asked?.kind ?? "domain");
  // Back and Forward change the address, and the type shown must follow it.
  useEffect(() => {
    if (askedKind) setKind(askedKind);
  }, [askedKind]);
  const { data, error, reload } = useApi<{ links: Pivot[]; sharing_note: string }>(
    asked ? `/api/pivots${query(asked)}` : null,
  );

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = String(new FormData(event.currentTarget).get("value") ?? "").trim();
    setParams(value ? { kind, value } : {});
  }

  return (
    <>
      <PageHeader
        title="Pivot links"
        description="Links to look a value up on other public services. nos-eye only builds the links; nothing is sent until you open one."
      >
        <form onSubmit={submit} className="grid max-w-2xl gap-3 sm:grid-cols-[10rem_1fr_auto] sm:items-end">
          <div className="grid gap-1.5">
            <Label htmlFor="pivot-kind">Type</Label>
            <Select value={kind} onValueChange={setKind}>
              <SelectTrigger id="pivot-kind">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(session?.pivot_kinds ?? ["domain"]).map((name) => (
                  <SelectItem key={name} value={name}>
                    {typeName(name)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="pivot-value">Value</Label>
            <Input
              key={asked ? `${asked.kind}:${asked.value}` : "empty"}
              id="pivot-value"
              name="value"
              required
              defaultValue={asked?.value ?? ""}
              className="font-mono"
              autoComplete="off"
              spellCheck={false}
              placeholder={PLACEHOLDERS[kind] ?? "value"}
            />
          </div>
          <Button type="submit">Build links</Button>
        </form>
      </PageHeader>
      {error ? (
        <ErrorState error={error} retry={reload} />
      ) : !asked ? (
        <Empty title="Enter a value">Pick its type and enter it to get the lookup links.</Empty>
      ) : data ? (
        data.links.length ? (
          <PivotList pivots={data.links} note={data.sharing_note} />
        ) : (
          <Empty title="No links for this value">Check that the type matches the value.</Empty>
        )
      ) : null}
    </>
  );
}

import { Plus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router";

import { FormError } from "@/components/states";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { post, type Case } from "@/lib/api";
import { useSession } from "@/lib/session";

export function NewCaseButton({ size }: { size?: "default" | "sm" }) {
  const navigate = useNavigate();
  const { session } = useSession();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error>();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError(undefined);
    try {
      const created = await post<Case>("/api/cases", {
        name: String(form.get("name") ?? ""),
        purpose: String(form.get("purpose") ?? ""),
        authorization_note: String(form.get("authorization_note") ?? ""),
        days: String(form.get("days") ?? "").trim() === "" ? (session?.defaults.retention_days ?? 90) : Number(form.get("days")),
      });
      setOpen(false);
      // The next step is the first scan, so its form opens on the new case.
      navigate(`/cases/${created.id}?scan=1`);
    } catch (reason) {
      setError(reason as Error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next);
        if (next) setError(undefined);
      }}
    >
      <DialogTrigger asChild>
        <Button size={size}>
          <Plus />
          New case
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>New case</DialogTitle>
          <DialogDescription>
            A case holds the scans for one purpose. When its retention period ends, new scans are refused and <code className="font-mono text-[0.8125rem]">nos-eye purge --expired</code> deletes it. Next you choose what to scan.
          </DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="grid gap-4">
          <div className="grid gap-1.5">
            <Label htmlFor="case-name">Name</Label>
            <Input id="case-name" name="name" required maxLength={200} placeholder="example.com exposure review" />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="case-purpose">Purpose</Label>
            <Textarea
              id="case-purpose"
              name="purpose"
              required
              maxLength={2000}
              placeholder="Why this research is done and who asked for it"
            />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="case-auth">Authorization note</Label>
            <Input id="case-auth" name="authorization_note" maxLength={2000} placeholder="Optional, for example a ticket number" />
          </div>
          <div className="grid gap-1.5">
            <Label htmlFor="case-days">Keep the data for (days)</Label>
            <Input
              id="case-days"
              name="days"
              type="number"
              min={1}
              max={3650}
              defaultValue={session?.defaults.retention_days ?? 90}
              className="w-32"
            />
          </div>
          <FormError error={error} />
          <DialogFooter>
            <Button type="submit" disabled={busy}>
              {busy ? "Creating" : "Create case"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

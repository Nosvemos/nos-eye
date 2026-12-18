import { Link } from "react-router";

import { PageHeader } from "@/components/layout";
import { Button } from "@/components/ui/button";

export function NotFoundPage() {
  return (
    <>
      <PageHeader title="No page here" description="The address does not match any page of nos-eye." />
      <Button asChild>
        <Link to="/">Go to the cases</Link>
      </Button>
    </>
  );
}

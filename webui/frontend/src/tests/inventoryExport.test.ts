import { describe, expect, it } from "vitest";
import {
  inventoryExportEndpoint,
  inventoryExportFallbackFilename,
  inventoryExportLabel,
  filenameFromContentDisposition,
} from "../views/inventoryExport";

describe("inventory export helpers", () => {
  it("maps export kinds to backend endpoints and fallback txt names", () => {
    expect(inventoryExportEndpoint("cpa")).toBe("/inventory/accounts/export-cpa");
    expect(inventoryExportEndpoint("sub2api")).toBe("/inventory/accounts/export-sub2api");
    expect(inventoryExportEndpoint("credentials")).toBe("/inventory/accounts/export-credentials");
    expect(inventoryExportFallbackFilename("cpa")).toBe("cpa-accounts.txt");
    expect(inventoryExportFallbackFilename("sub2api")).toBe("sub2api-accounts.txt");
    expect(inventoryExportFallbackFilename("credentials")).toBe("credentials-accounts.txt");
    expect(inventoryExportLabel("credentials")).toBe("凭据");
  });

  it("extracts download filename from content-disposition", () => {
    const header = 'attachment; filename="cpa-accounts-20260516-120000.txt"';

    expect(filenameFromContentDisposition(header, "fallback.txt")).toBe("cpa-accounts-20260516-120000.txt");
    expect(filenameFromContentDisposition("", "fallback.txt")).toBe("fallback.txt");
  });
});

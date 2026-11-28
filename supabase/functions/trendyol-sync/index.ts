import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "jsr:@supabase/supabase-js@2";

const sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const BASE = "https://apigw.trendyol.com/integration";
const DAY = 86400000;

const SETTLEMENT_TYPES = [
  "Sale", "Return", "Discount", "DiscountCancel", "Coupon", "CouponCancel",
  "ProvisionPositive", "ProvisionNegative", "ManualRefund", "ManuelRefund", "ManualRefundCancel",
];
const OTHER_TYPES = [
  "Stoppage", "CashAdvance", "WireTransfer", "IncomingTransfer", "ReturnInvoice",
  "CommissionAgreementInvoice", "PaymentOrder", "DeductionInvoices", "FinancialItem",
];

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const ts = (v: unknown) => (v == null || v === "" ? null : new Date(Number(v)).toISOString());
const num = (v: unknown) => (v == null || v === "" ? null : Number(v));

async function getSetting(key: string) {
  const { data } = await sb.from("ty_settings").select("value").eq("key", key).maybeSingle();
  return data?.value ?? null;
}

function makeClient(sellerId: string, key: string, secret: string) {
  const auth = "Basic " + btoa(`${key}:${secret}`);
  return async function tyGet(url: string) {
    for (let attempt = 0; attempt < 4; attempt++) {
      const r = await fetch(url, {
        headers: { Authorization: auth, "User-Agent": `${sellerId} - SelfIntegration`, Accept: "application/json" },
      });
      if (r.status === 429 || r.status >= 500) { await sleep(1500 * (attempt + 1)); continue; }
      const text = await r.text();
      if (!r.ok) throw new Error(`HTTP ${r.status} ${url.split("?")[0]} :: ${text.slice(0, 300)}`);
      return text ? JSON.parse(text) : {};
    }
    throw new Error("Trendyol API yanıt vermedi (429/5xx)");
  };
}

type TyGet = ReturnType<typeof makeClient>;

async function syncFinance(tyGet: TyGet, sellerId: string, kind: "settlements" | "otherfinancials", from: number, to: number) {
  const types = kind === "settlements" ? SETTLEMENT_TYPES : OTHER_TYPES;
  let count = 0;
  const errors: string[] = [];
  for (let s = from; s < to; s += 15 * DAY - 1000) {
    const e = Math.min(s + 15 * DAY - 1000, to);
    const groups: string[][] = types.map((t) => [t]);
    for (const g of groups) {
      const t = g[0];
      const typeParam = g.length > 1 ? `transactionTypes=${g.join(",")}` : `transactionType=${t}`;
      let page = 0, totalPages = 1;
      while (page < totalPages) {
        const url = `${BASE}/finance/che/sellers/${sellerId}/${kind}?${typeParam}&startDate=${s}&endDate=${e}&page=${page}&size=1000&supplierId=${sellerId}`;
        let j: any;
        try { j = await tyGet(url); } catch (err) { const m = (err as Error).message; if (!m.includes("invalid.transactionType")) errors.push(`${kind}/${g.join(",")}: ${m}`); break; }
        totalPages = j.totalPages ?? 1;
        const rows = (j.content ?? []).map((c: any) => ({
          id: `${kind === "settlements" ? "s" : "o"}:${c.id}`,
          source: kind === "settlements" ? "settlements" : "other",
          transaction_type: c.transactionType ?? t,
          transaction_date: ts(c.transactionDate),
          barcode: c.barcode ?? null,
          description: c.description ?? null,
          debt: num(c.debt) ?? 0,
          credit: num(c.credit) ?? 0,
          commission_rate: num(c.commissionRate),
          commission_amount: num(c.commissionAmount),
          seller_revenue: num(c.sellerRevenue),
          order_number: c.orderNumber ?? null,
          shipment_package_id: num(c.shipmentPackageId),
          order_date: ts(c.orderDate),
          payment_date: ts(c.paymentDate),
          raw: c,
          synced_at: new Date().toISOString(),
        }));
        if (rows.length) {
          const { error } = await sb.from("ty_settlements").upsert(rows);
          if (error) errors.push(`db ${kind}: ${error.message}`);
          count += rows.length;
        }
        page++;
      }
    }
  }
  return { count, errors };
}

async function syncOrders(tyGet: TyGet, sellerId: string, from: number, to: number) {
  let count = 0;
  const errors: string[] = [];
  for (let s = from; s < to; s += 14 * DAY - 1000) {
    const e = Math.min(s + 14 * DAY - 1000, to);
    let page = 0, totalPages = 1;
    while (page < totalPages && page < 50) {
      const url = `${BASE}/order/sellers/${sellerId}/v2/orders?startDate=${s}&endDate=${e}&page=${page}&size=200&orderByField=PackageLastModifiedDate&orderByDirection=ASC`;
      let j: any;
      try { j = await tyGet(url); } catch (err) { errors.push(`orders: ${(err as Error).message}`); break; }
      totalPages = j.totalPages ?? 1;
      const rows: any[] = [];
      for (const p of j.content ?? []) {
        for (const l of p.lines ?? []) {
          rows.push({
            shipment_package_id: num(p.shipmentPackageId ?? p.id),
            line_id: num(l.lineId ?? l.id),
            order_number: p.orderNumber ?? null,
            order_date: ts(p.orderDate),
            package_status: p.shipmentPackageStatus ?? p.status ?? null,
            line_status: l.orderLineItemStatusName ?? null,
            barcode: l.barcode ?? null,
            stock_code: l.stockCode ?? l.merchantSku ?? null,
            product_name: l.productName ?? null,
            quantity: num(l.quantity),
            line_gross: num(l.lineGrossAmount ?? l.amount),
            line_total_discount: num(l.lineTotalDiscount ?? l.discount),
            line_seller_discount: num(l.lineSellerDiscount),
            line_ty_discount: num(l.lineTyDiscount ?? l.tyDiscount),
            line_unit_price: num(l.lineUnitPrice ?? l.price),
            commission_rate: num(l.commission),
            vat_rate: num(l.vatRate ?? l.vatBaseAmount),
            cargo_provider: p.cargoProviderName ?? null,
            deci: num(p.cargoDeci ?? p.deci),
            last_modified: ts(p.lastModifiedDate),
            raw: { package: { ...p, lines: undefined }, line: l },
            synced_at: new Date().toISOString(),
          });
        }
      }
      const valid = rows.filter((r) => r.shipment_package_id != null && r.line_id != null);
      if (valid.length) {
        const { error } = await sb.from("ty_order_lines").upsert(valid);
        if (error) errors.push(`db orders: ${error.message}`);
        count += valid.length;
      }
      page++;
    }
  }
  return { count, errors };
}

Deno.serve(async (req) => {
  const token = req.headers.get("x-sync-token") ?? new URL(req.url).searchParams.get("token");
  const expected = await getSetting("sync_token");
  if (!expected || token !== expected) return new Response("unauthorized", { status: 401 });

  let body: any = {};
  try { body = await req.json(); } catch { /* empty */ }

  const sellerId = Deno.env.get("TRENDYOL_SELLER_ID") ?? (await getSetting("seller_id"));
  // Vault (updated from chat) takes precedence over dashboard env secrets.
  let key: string | undefined, secret: string | undefined;
  {
    const { data } = await sb.rpc("ty_get_creds");
    const c = Array.isArray(data) ? data[0] : data;
    key = c?.api_key || Deno.env.get("TRENDYOL_API_KEY");
    secret = c?.api_secret || Deno.env.get("TRENDYOL_API_SECRET");
  }
  if (!sellerId || !key || !secret) {
    return Response.json({ ok: false, error: "TRENDYOL_API_KEY / TRENDYOL_API_SECRET tanımlı değil" }, { status: 400 });
  }
  const tyGet = makeClient(sellerId, key, secret);

  const now = Date.now();
  const to = body.to ? Number(body.to) : now;
  const from = body.from ? Number(body.from) : to - (Number(body.days ?? 35)) * DAY;
  const parts: string[] = body.parts ?? ["settlements", "other", "orders"];

  const { data: logRow } = await sb.from("ty_sync_log")
    .insert({ range_from: new Date(from).toISOString(), range_to: new Date(to).toISOString() })
    .select("id").single();

  const result: Record<string, unknown> = {};
  try {
    if (parts.includes("settlements")) result.settlements = await syncFinance(tyGet, sellerId, "settlements", from, to);
    if (parts.includes("other")) result.other = await syncFinance(tyGet, sellerId, "otherfinancials", from, to);
    if (parts.includes("orders")) result.orders = await syncOrders(tyGet, sellerId, from, to);
    const ok = Object.values(result).every((r: any) => !r.errors?.length);
    await sb.from("ty_sync_log").update({ finished_at: new Date().toISOString(), ok, detail: result }).eq("id", logRow?.id);
    return Response.json({ ok, ...result });
  } catch (e) {
    await sb.from("ty_sync_log").update({ finished_at: new Date().toISOString(), ok: false, detail: { error: String(e), ...result } }).eq("id", logRow?.id);
    return Response.json({ ok: false, error: String(e) }, { status: 500 });
  }
});

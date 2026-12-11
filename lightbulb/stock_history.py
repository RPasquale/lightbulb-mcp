"""Stock history: stock positions opened with the months before the first governed day, from three host reads.

A business that starts today has a stock count, a ledger of invoice lines,
and a list of the purchase orders it placed and received.  The inventory
chain could hold the count but not the history, so the supplier scorecard
and the stockout ledger began empty.  ``import_stock_history`` replays the
history into each position as recorded facts:

    opening level (reconstructed) -> past purchases and invoiced sales in date order -> the real count

* the opening level at ``history_start`` is arithmetic, not a count: the
  units counted, plus the units invoiced since, less the units received
  since.  It opens the position through the reconstruction lane, and the
  ledger says so (``opening_basis == "reconstructed"``);
* every delivery is one ``record_past_purchase`` and the invoice lines
  between two deliveries are one sealed ``invoice_sale`` window, so the
  on-hand timeline is exact to the day;
* the real count closes the replay as a recount.  The arithmetic makes the
  variance zero, so a position that reaches it reconciles by construction;
* an order that was placed and has not arrived becomes the position's open
  purchase, so its goods can be received.  When several are open the one
  due first is the position's own purchase and the rest are carried beside it.

A position whose history cannot be true is not forced: when the opening
level or any day's level would be negative, when a delivery came from a
supplier other than the policy's, or when the history needs more
transitions than a position holds, the position opens from the real count
alone and the report says why.  Nothing here reads a provider or persists
anything; the caller keeps the states.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from decimal import Decimal
from typing import Any

from lightbulb.company_engine_core import Rejected, detached, parsed, stable_digest, timestamp
from lightbulb.inventory_chain import (
    INVENTORY_LIFECYCLE,
    INVOICE_TOOLS,
    MAX_INVENTORY_TRANSITIONS,
    PURCHASE_HISTORY_TOOLS,
    STOCK_RECONSTRUCTION_TOOL,
    InventoryChainPlan,
    _invoiced_sales,
    MAX_FURTHER_PURCHASES,
    _open_purchase,
    _past_purchase,
    _provenance,
    _row_matches,
    _rows,
    _stamp_of,
    count_receipt,
    invoiced_sale_receipt,
)

STOCK_HISTORY_SCHEMA = "lightbulb.stock_history_import.v1"
_QTY = Decimal("0.001")


class StockHistoryError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _require(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise StockHistoryError(code, message)


def _read(source: Sequence[Any], *, tools: frozenset[str], code: str, names: tuple[str, ...]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    _require(len(source) == 2, code, "a read is its provenance and its payload")
    prov = _provenance(source[0], tools=tools, lanes=("host_read", "governed_read"), code=code)
    _require(str(prov["output_digest"]) == stable_digest(detached(source[1])), code, "the provenance does not seal this exact read")
    return prov, _rows(source[1], *names)


def _units(value: Any) -> Decimal:
    return Decimal(str(value)).quantize(_QTY)


def _position_history(policy: Any, *, counted: Decimal, counted_at: str, history_start: str, sales_rows: Sequence[Mapping[str, Any]], purchase_rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """What one position's history holds and whether it can be replayed: the opening level, the deliveries, and the first reason it cannot."""

    start, end = parsed(history_start), parsed(counted_at)
    sold_by_stamp: dict[str, Decimal] = {}
    credit_lines = 0
    for row in sales_rows:
        when, units = row.get("invoiced_at") or row.get("invoice_date") or row.get("date"), row.get("units", row.get("quantity"))
        _require(when is not None and units is not None, "SALES_INCOMPLETE", "an invoice line carries its date and its units")
        stamp = _stamp_of(when, field_name="invoiced_at")
        if not (start <= parsed(stamp) < end):
            continue
        if Decimal(str(units)) <= 0:
            credit_lines += 1
            continue
        sold_by_stamp[stamp] = sold_by_stamp.get(stamp, Decimal("0")) + _units(units)
    deliveries: list[dict[str, Any]] = []
    open_orders, other_supplier = 0, 0
    open_rows: list[dict[str, Any]] = []
    seen: dict[str, int] = {}
    for row in purchase_rows:
        received_at = row.get("received_at") or row.get("received_date")
        if received_at is None or row.get("received_quantity") is None or Decimal(str(row["received_quantity"])) <= 0:
            open_orders += 1
            if str(row.get("supplier_ref") or row.get("supplier") or "") == str(policy.supplier_ref) and (row.get("po_ref") or row.get("purchase_order_ref")):
                open_rows.append(dict(row))
            continue
        stamp = _stamp_of(received_at, field_name="received_at")
        if not (start <= parsed(stamp) < end):
            continue
        if str(row.get("supplier_ref") or row.get("supplier") or "") != str(policy.supplier_ref):
            other_supplier += 1
        po_ref = str(row.get("po_ref") or row.get("purchase_order_ref") or "")
        _require(bool(po_ref), "PAST_PURCHASE_INCOMPLETE", f"a delivery of {policy.sku_ref} names no purchase order")
        seen[po_ref] = seen.get(po_ref, 0) + 1
        fact = dict(row)
        if fact.get("receipt_ref") is None and seen[po_ref] > 1:
            fact["receipt_ref"] = f"{po_ref}#{seen[po_ref]}"
        deliveries.append({"at": stamp, "po_ref": po_ref, "units": _units(row["received_quantity"]), "row": fact})
    deliveries.sort(key=lambda item: parsed(item["at"]))
    sold = sum(sold_by_stamp.values(), Decimal("0"))
    received = sum((item["units"] for item in deliveries), Decimal("0"))
    opening = (counted + sold - received).quantize(_QTY)
    reason: str | None = None
    if other_supplier:
        reason = f"{other_supplier} delivery(ies) came from a supplier other than the policy's {policy.supplier_ref}"
    elif opening < 0:
        reason = f"the history does not reconcile: {counted} counted plus {sold} invoiced less {received} received puts {opening} on the shelf at the start"
    else:
        # deliveries land before the same instant's invoices, as the replay applies them
        level = opening
        moves = sorted([(parsed(item["at"]), 0, item["units"]) for item in deliveries] + [(parsed(stamp), 1, -units) for stamp, units in sold_by_stamp.items()], key=lambda move: (move[0], move[1]))
        for when, _order, delta in moves:
            level += delta
            if level < 0:
                reason = f"the history does not reconcile: invoices on {when.date().isoformat()} take the shelf to {level.quantize(_QTY)}"
                break
    windows = 0
    cursor = history_start
    for boundary in [*[item["at"] for item in deliveries], counted_at]:
        if any(parsed(cursor) <= parsed(stamp) < parsed(boundary) for stamp in sold_by_stamp):
            windows += 1
        cursor = boundary
    transitions = 2 + len(deliveries) + windows + len(open_rows)
    if reason is None and transitions > MAX_INVENTORY_TRANSITIONS:
        reason = f"the history needs {transitions} transitions and a position holds {MAX_INVENTORY_TRANSITIONS}; start it later"
    return {"opening": opening, "sold": sold, "received": received, "deliveries": deliveries, "sales_windows": windows, "credit_lines": credit_lines, "open_orders": open_orders, "transitions": transitions, "reason": reason, "has_sales": bool(sold_by_stamp), "open_rows": sorted(open_rows, key=lambda row: str(row.get("expected_receipt_at") or row.get("expected_date") or row.get("due_date") or row.get("ordered_at") or row.get("order_date") or ""))}


def import_stock_history(plan: InventoryChainPlan | Mapping[str, Any], scope: Mapping[str, Any], *, count: Sequence[Any], sales: Sequence[Any], purchases: Sequence[Any], history_start: str, actor_ref: str) -> dict[str, Any]:
    """Open every policy's stock position with its history, from the count, the invoice lines, and the purchase history.

    ``count``, ``sales`` and ``purchases`` are each ``(provenance, payload)`` from a host-lane read.
    ``scope`` is the engine scope without ``entity_ref``; each position is ``stock:<sku>@<location>``.
    Returns the candidate states by position, a row per position saying what was replayed or why it
    was not, and totals.  Orders in the purchase read that have not arrived are counted and left alone.
    """

    parsed_plan = plan if isinstance(plan, InventoryChainPlan) else InventoryChainPlan.model_validate(detached(plan))
    start = timestamp(history_start, field_name="history_start")
    count_prov, count_payload = count[0], count[1]
    sales_prov, sales_rows = _read(sales, tools=INVOICE_TOOLS, code="SALES_NOT_BOUND", names=("lines", "invoice_lines"))
    purchase_prov, purchase_rows = _read(purchases, tools=PURCHASE_HISTORY_TOOLS, code="PAST_PURCHASE_NOT_BOUND", names=("purchases", "purchase_orders", "receipts"))
    base_scope = {key: value for key, value in dict(detached(scope)).items() if key != "entity_ref"}

    prepared: list[dict[str, Any]] = []
    for policy in parsed_plan.policies:
        real = count_receipt(parsed_plan, count_prov, count_payload, sku_ref=policy.sku_ref, location_ref=policy.location_ref)
        _require(parsed(real["counted_at"]) > parsed(start), "HISTORY_EMPTY", f"{policy.key} was counted {real['counted_at']}; the history must start before the count")
        mine = lambda row, policy=policy: _row_matches(row, sku_ref=policy.sku_ref, location_ref=policy.location_ref)  # noqa: E731
        own_sales = [row for row in sales_rows if mine(row)]
        facts = _position_history(policy, counted=Decimal(real["on_hand"]), counted_at=real["counted_at"], history_start=start, sales_rows=own_sales, purchase_rows=[row for row in purchase_rows if mine(row)])
        prepared.append({"policy": policy, "real": real, "sales": own_sales, **facts})

    replayable = [item for item in prepared if item["reason"] is None]
    opening_payload = {"levels": [{"sku_ref": item["policy"].sku_ref, "location_ref": item["policy"].location_ref, "on_hand": str(item["opening"]), "updated_at": start} for item in replayable], "basis": "counted units plus units invoiced since less units received since", "history_start": start}
    opening_digest = stable_digest(opening_payload)
    sources = [str(dict(detached(count_prov)).get("provenance_digest")), str(sales_prov["provenance_digest"]), str(purchase_prov["provenance_digest"])]
    opening_prov = {"lane": "host_read", "source_tool": STOCK_RECONSTRUCTION_TOOL, "observation_ref": f"reconstruction:{opening_digest[:16]}", "provenance_digest": stable_digest({"sources": sources, "digest": opening_digest}), "output_digest": opening_digest, "completed_at": start}

    states: dict[str, Any] = {}
    rows: list[dict[str, Any]] = []
    for item in prepared:
        policy, real = item["policy"], item["real"]
        entity_ref = f"stock:{policy.sku_ref}@{policy.location_ref}"
        position_scope = {**base_scope, "entity_ref": entity_ref}
        row = {"position_ref": entity_ref, "sku_ref": policy.sku_ref, "location_ref": policy.location_ref, "history": item["reason"] is None, "reason": item["reason"], "counted_on_hand": real["on_hand"], "counted_at": real["counted_at"], "opening_on_hand": str(item["opening"]) if item["reason"] is None else None, "invoiced_units": str(item["sold"].quantize(_QTY)), "received_units": str(item["received"].quantize(_QTY)), "deliveries": len(item["deliveries"]), "sales_windows": item["sales_windows"] if item["reason"] is None else 0, "credit_lines": item["credit_lines"], "open_orders": item["open_orders"], "open_order_adopted": None, "open_orders_left": item["open_orders"]}
        adopts: list[dict[str, Any]] = []
        if item["open_rows"] and not parsed_plan.require_purchase_authority:
            # every order still to arrive is adopted, the one due first as the position's own purchase
            for number, open_row in enumerate(item["open_rows"][:MAX_FURTHER_PURCHASES + 1]):
                po_ref = str(open_row.get("po_ref") or open_row.get("purchase_order_ref"))
                suffix = "adopt" if number == 0 else f"adopt:{number + 1}"
                adopts.append({"event": "adopt_open_purchase", "transition_ref": f"history:{entity_ref}:{suffix}", "idempotency_key": f"history:{entity_ref}:{suffix}", "occurred_at": real["counted_at"], "actor_ref": actor_ref, "receipt": _open_purchase(purchase_prov, open_row, po_ref=po_ref, lead_time_days=policy.lead_time_days)})
            row.update({"open_order_adopted": adopts[0]["receipt"]["po_ref"], "open_orders_adopted": [draft["receipt"]["po_ref"] for draft in adopts], "open_orders_left": item["open_orders"] - len(adopts)})
        if item["reason"] is not None:
            state = INVENTORY_LIFECYCLE.open(parsed_plan, position_scope, opened_at=real["counted_at"], actor_ref=actor_ref, receipt=real)
            if adopts:
                try:
                    state = INVENTORY_LIFECYCLE.advance_many(parsed_plan, state, adopts)
                except Rejected as exc:
                    raise StockHistoryError(exc.code, f"{entity_ref} refused its open order: {exc.instructions}"[:400]) from exc
            states[entity_ref] = state
            rows.append({**row, "transitions": state.version})
            continue
        state = INVENTORY_LIFECYCLE.open(parsed_plan, position_scope, opened_at=start, actor_ref=actor_ref, receipt=count_receipt(parsed_plan, opening_prov, opening_payload, sku_ref=policy.sku_ref, location_ref=policy.location_ref))
        drafts: list[dict[str, Any]] = []

        def advance(event: str, receipt: Mapping[str, Any], at: str, reason: str | None = None) -> None:
            ref = f"history:{entity_ref}:{len(drafts) + 1}"
            drafts.append({"event": event, "transition_ref": ref, "idempotency_key": ref, "occurred_at": at, "actor_ref": actor_ref, "receipt": dict(receipt), **({"reason": reason} if reason else {})})

        def sell(window_start: str, window_end: str) -> None:
            if not any(parsed(window_start) <= parsed(_stamp_of(line.get("invoiced_at") or line.get("invoice_date") or line.get("date"), field_name="invoiced_at")) < parsed(window_end) and Decimal(str(line.get("units", line.get("quantity")))) > 0 for line in item["sales"]):
                return
            doc = _invoiced_sales(parsed_plan, sales_prov, item["sales"], sku_ref=policy.sku_ref, location_ref=policy.location_ref, batch_ref=f"invoices:{policy.sku_ref}:{window_start[:10]}:{window_end[:10]}", window_start=window_start, window_end=window_end)
            advance("invoice_sale", invoiced_sale_receipt(doc), window_end)

        cursor = start
        for delivery in item["deliveries"]:
            if parsed(delivery["at"]) > parsed(cursor):
                sell(cursor, delivery["at"])
                cursor = delivery["at"]
            advance("record_past_purchase", _past_purchase(purchase_prov, delivery["row"], po_ref=delivery["po_ref"]), delivery["at"])
        sell(cursor, real["counted_at"])
        advance("recount", real, real["counted_at"], reason="history import reconciled to the count")
        drafts.extend(adopts)
        try:
            state = INVENTORY_LIFECYCLE.advance_many(parsed_plan, state, drafts)
        except Rejected as exc:
            raise StockHistoryError(exc.code, f"{entity_ref} refused its history: {exc.instructions}"[:400]) from exc
        _require(state.status != "reconciliation_required", "HISTORY_DOES_NOT_RECONCILE", f"{entity_ref}: {state.ledger.reconciliation_reason}")
        states[entity_ref] = state
        rows.append({**row, "transitions": state.version})
    summary = {"schema": STOCK_HISTORY_SCHEMA, "company_ref": parsed_plan.company_ref, "currency": parsed_plan.currency, "plan_digest": parsed_plan.plan_digest, "history_start": start, "positions": len(rows), "with_history": sum(1 for row in rows if row["history"]), "without_history": sum(1 for row in rows if not row["history"]), "rows": rows, "source_digests": [str(dict(detached(count_prov)).get("output_digest")), str(sales_prov["output_digest"]), str(purchase_prov["output_digest"])]}
    return {**summary, "import_digest": stable_digest(summary), "states": states}


STOCK_HISTORY_MANIFEST: dict[str, Any] = {
    "schema": "lightbulb.company_engine_manifest.v1",
    "engine": "stock_history",
    "golden_loop": "inventory.demand_signal_to_replenished_stock@0.1.0",
    "stages": ["bind_three_host_reads", "reconstruct_opening_levels", "replay_deliveries_and_invoiced_sales", "close_on_the_real_count", "report_positions_without_history"],
    "required_connectors": ["lightbulb.sdk_engine_state"],
    "hard_rules": [
        "the opening level is arithmetic from the count, the invoices, and the deliveries, and the ledger marks it reconstructed",
        "a history that would put a negative quantity on the shelf is not replayed; the position opens from the real count and the report says why",
        "every replayed position ends on the real count with no variance",
        "every order still to arrive is adopted: the one due first as the position's own purchase, the rest beside it",
        "nothing here reads a provider or persists anything",
    ],
}

__all__ = ["STOCK_HISTORY_MANIFEST", "STOCK_HISTORY_SCHEMA", "StockHistoryError", "import_stock_history"]

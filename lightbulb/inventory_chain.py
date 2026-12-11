"""The inventory chain: one replay-fenced stock position per SKU and location, from a counted position to costed units sold.

Stock is cash the storefront chain never saw.  Supply-chain controls
evaluated replenishment plan lines as a no-effect projection, the product
cycle carried an inventory-readiness flag, and settled batches counted the
units each SKU sold, but nothing held the position: no ledger said what was
on hand, at what cost, when to reorder, what the supplier was owed for it,
or what the units that sold actually cost.  ``INVENTORY_LIFECYCLE`` does:

    counted -> reorder_proposed -> purchase_committed -> received -> counted   (the cycle)
    counted | reorder_proposed | purchase_committed | received
            -(recognise_cogs | recount | write_down)-> same status
    recount beyond the tolerance, or units sold beyond the units held
            -> reconciliation_required                                        (terminal)
    any non-terminal -> discontinued                                          (terminal, with a reason)

Every hop consumes a sealed artifact and the caller asserts nothing:

* ``count_receipt`` opens the position from a host-lane inventory read;
  the opening cost is the policy's standard unit cost.
* ``reorder_proposal`` is computed from the policy (reorder point, safety
  stock, lead time) and the position; the guard recomputes it.
* ``purchase_receipt`` commits the exact proposed quantity to the policy's
  supplier; a plan may demand a ``commitment`` authority proof.
* ``goods_receipt`` consumes a host-lane receiving read against the open
  purchase; short receipts are allowed, late ones need reconciliation.
* ``landed_cost_receipt`` consumes the supplier's paid or approved
  ``PayableCaseState`` replayed against its plan: the bill must equal the
  purchase price of the units received (the three-way match), freight and
  duty are operator lines with evidence, and the weighted average unit
  cost moves.
* ``cogs_receipt`` consumes a settled ``SettlementBatchState`` replayed
  against its plan and takes this SKU's units from the batch's own lines;
  cost of goods sold is those units at the average cost, and a batch is
  costed once.
* ``invoiced_sale_receipt`` consumes a sealed ``InvoicedSales`` document
  (``invoiced_sales``): this SKU's dated invoice lines from one host-lane
  read of the accounting system, for a business that sells on invoice and
  never settles a storefront batch.  The units cost stock at the average
  cost exactly as a settled batch's do, windows never overlap, and no line
  reaches back before the last count.
* ``supplier_order`` sizes one supplier's whole order: every policy can
  carry a ``case_size`` and the plan a minimum order amount per supplier.
  Quantities are whole cartons, and an order under the minimum is topped
  up one carton at a time on the position furthest below its own order
  level.  The sealed document rides on each position's proposal and the
  guard holds the position to its line.
* ``open_purchase_receipt`` adopts a purchase order that was already
  placed and has not arrived when the position is first governed here, so
  its goods can be received and its bill matched like any other order.
* ``past_purchase_receipt`` records one delivery of a purchase order that
  was placed and received before the position was governed here: the
  order, its dates, and the units that arrived come from a host-lane read
  and are facts, not a proposal.  It adds the units at the order's price
  and gives the supplier scorecard and the stockout ledger their history.

``inventory_cogs_receipt`` hands the cost register the COGS of one batch as
a proven source; ``expected_bill`` tells the payables chain what a supplier
bill for the open purchase must look like.  Nothing here reads a provider,
writes to one, or persists anything.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from decimal import ROUND_CEILING, Decimal
from typing import Any, Literal

from pydantic import Field, ValidationInfo, field_validator, model_validator

from lightbulb.company_engine_core import (
    GENESIS_DIGEST,
    MONEY_QUANTUM,
    BoundedText,
    CurrencyCode,
    LifecycleSpec,
    OpaqueRef,
    Sha256Digest,
    ShortText,
    StrictModel,
    add_days,
    decimal_value,
    detached,
    parsed,
    require,
    seal,
    sealed_digest,
    skip_digests,
    stable_digest,
    timestamp,
)

INVENTORY_KIND = "inventory_chain"
INVENTORY_GOLDEN_LOOP = "inventory.demand_signal_to_replenished_stock@0.1.0"
INVENTORY_PLAN_SCHEMA = "lightbulb.inventory_chain_plan.v1"
EXPECTED_BILL_SCHEMA = "lightbulb.inventory_expected_bill.v1"
MAX_INVENTORY_TRANSITIONS = 400
INVENTORY_TOOLS: frozenset[str] = frozenset({"shopify.get_inventory_levels", "square.get_inventory", "ecommerce.inventory_levels", "host.stock_count", "lightbulb.stock_reconstruction"})
RECEIVING_TOOLS: frozenset[str] = frozenset({"host.goods_receipt", "supplier.advice_shipping_notice", "shopify.get_inventory_levels", "square.get_inventory"})
SETTLED_BATCH_STATUSES: frozenset[str] = frozenset({"payout_settled", "net_revenue_recorded", "reconciled"})
COSTABLE_PAYABLE_STATUSES: frozenset[str] = frozenset({"approved", "scheduled", "paid", "cleared"})
STOCK_RECONSTRUCTION_TOOL = "lightbulb.stock_reconstruction"
INVOICE_TOOLS: frozenset[str] = frozenset({"host.invoice_lines", "host.ledger_invoices", "xero.list_invoices", "quickbooks.list_invoices"})
PURCHASE_HISTORY_TOOLS: frozenset[str] = frozenset({"host.purchase_history", "host.goods_receipt", "supplier.advice_shipping_notice"})
INVOICED_SALES_SCHEMA = "lightbulb.inventory_invoiced_sales.v1"
SUPPLIER_ORDER_SCHEMA = "lightbulb.inventory_supplier_order.v1"
MAX_TOP_UP_CARTONS = 10000
MAX_INVOICED_SALE_LINES = 2000
MAX_FURTHER_PURCHASES = 50
_QTY = Decimal("0.001")
_HUNDRED = Decimal("100")

INVENTORY_STATUSES: tuple[str, ...] = ("counted", "reorder_proposed", "purchase_committed", "received", "reconciliation_required", "discontinued")
TERMINAL_INVENTORY_STATUSES: frozenset[str] = frozenset({"reconciliation_required", "discontinued"})
INVENTORY_EVENTS: tuple[str, ...] = ("count", "recognise_cogs", "propose_reorder", "commit_purchase", "receive", "record_landed_cost", "recount", "write_down", "restock", "issue", "invoice_sale", "record_past_purchase", "adopt_open_purchase", "order_again", "receive_further", "record_further_landed_cost", "discontinue")
_OPEN: tuple[str, ...] = ("counted", "reorder_proposed", "purchase_committed", "received")
_INVENTORY_TABLE: dict[tuple[str, str], str] = {
    ("new", "count"): "counted",
    ("counted", "propose_reorder"): "reorder_proposed",
    ("counted", "adopt_open_purchase"): "purchase_committed",
    ("purchase_committed", "adopt_open_purchase"): "purchase_committed",
    ("received", "adopt_open_purchase"): "received",
    ("purchase_committed", "order_again"): "purchase_committed",
    ("received", "order_again"): "received",
    **{(status, "receive_further"): status for status in _OPEN},
    **{(status, "record_further_landed_cost"): status for status in _OPEN},
    ("reorder_proposed", "commit_purchase"): "purchase_committed",
    ("purchase_committed", "receive"): "received",
    ("received", "record_landed_cost"): "counted",
    **{(status, "recognise_cogs"): status for status in _OPEN},
    **{(status, "recount"): status for status in _OPEN},
    **{(status, "write_down"): status for status in _OPEN},
    **{(status, "restock"): status for status in _OPEN},
    **{(status, "issue"): status for status in _OPEN},
    **{(status, "invoice_sale"): status for status in _OPEN},
    **{(status, "record_past_purchase"): status for status in _OPEN},
    **{(status, "discontinue"): "discontinued" for status in _OPEN},
}


class InventoryChainError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _require(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise InventoryChainError(code, message)


def _dec(value: Any, *, field_name: str, quantum: Decimal, allow_negative: bool = False) -> Decimal:
    """Exact decimal parsing at the field's own quantum; money helpers round to cents, quantities and unit costs do not."""

    try:
        result = Decimal(str(value))
    except Exception as exc:  # noqa: BLE001 - any non-decimal input is one refusal
        raise ValueError(f"{field_name} must be a decimal number") from exc
    if not result.is_finite():
        raise ValueError(f"{field_name} must be finite")
    if result < 0 and not allow_negative:
        raise ValueError(f"{field_name} must not be negative")
    return result.quantize(quantum)


def _qty(value: Any, *, field_name: str) -> Decimal:
    return _dec(value, field_name=field_name, quantum=_QTY)


# --------------------------------------------------------------------------- #
# Plan
# --------------------------------------------------------------------------- #


class SkuPolicy(StrictModel):
    sku_ref: OpaqueRef
    location_ref: OpaqueRef
    supplier_ref: OpaqueRef
    unit_of_measure: ShortText = "each"
    standard_unit_cost: Decimal
    reorder_point: Decimal
    reorder_quantity: Decimal
    safety_stock: Decimal = Field(default=Decimal("0"), validate_default=True)
    lead_time_days: int = Field(default=14, ge=0, le=365)
    case_size: Decimal | None = None

    @field_validator("case_size", mode="before")
    @classmethod
    def _case(cls, value: Any) -> Decimal | None:
        return None if value is None else _qty(value, field_name="case_size")

    @field_validator("standard_unit_cost", mode="before")
    @classmethod
    def _money(cls, value: Any) -> Decimal:
        return decimal_value(value, field_name="standard_unit_cost")

    @field_validator("reorder_point", "reorder_quantity", "safety_stock", mode="before")
    @classmethod
    def _quantities(cls, value: Any, info: ValidationInfo) -> Decimal:
        return _qty(value, field_name=str(info.field_name))

    @model_validator(mode="after")
    def _guard(self) -> "SkuPolicy":
        if self.standard_unit_cost <= 0 or self.reorder_quantity <= 0:
            raise ValueError("a policy prices a unit and reorders a positive quantity")
        if self.case_size is not None and self.case_size <= 0:
            raise ValueError("a case holds a positive quantity")
        return self

    @property
    def key(self) -> str:
        return f"{self.sku_ref}@{self.location_ref}"


class SupplierMinimum(StrictModel):
    """The smallest order a supplier accepts, in the plan's currency at the policies' standard unit costs."""

    supplier_ref: OpaqueRef
    minimum_amount: Decimal

    @field_validator("minimum_amount", mode="before")
    @classmethod
    def _amount(cls, value: Any) -> Decimal:
        return decimal_value(value, field_name="minimum_amount")

    @model_validator(mode="after")
    def _guard(self) -> "SupplierMinimum":
        if self.minimum_amount <= 0:
            raise ValueError("a supplier minimum is a positive amount")
        return self


class InventoryChainPlan(StrictModel):
    """What the chain enforces: the per-SKU policies, the count tolerance, the receipt window, and whether purchases need authority."""

    schema_id: str = Field(default=INVENTORY_PLAN_SCHEMA, alias="schema")
    company_ref: OpaqueRef
    currency: CurrencyCode
    policies: tuple[SkuPolicy, ...] = Field(min_length=1, max_length=2000)
    count_variance_tolerance_percent: Decimal = Field(default=Decimal("2"), validate_default=True)
    late_receipt_tolerance_days: int = Field(default=14, ge=0, le=180)
    dead_stock_days: int = Field(default=90, ge=1, le=730)
    require_purchase_authority: bool = False
    supplier_minimums: tuple[SupplierMinimum, ...] | None = Field(default=None, min_length=1, max_length=2000)
    product_plan_digest: Sha256Digest | None = None
    plan_digest: Sha256Digest = GENESIS_DIGEST

    @field_validator("policies", "supplier_minimums", mode="before")
    @classmethod
    def _policies(cls, value: Any) -> Any:
        return tuple(value) if isinstance(value, list) else value

    @field_validator("count_variance_tolerance_percent", mode="before")
    @classmethod
    def _percent(cls, value: Any) -> Decimal:
        return decimal_value(value, field_name="count_variance_tolerance_percent")

    @model_validator(mode="after")
    def _guard(self, info: ValidationInfo) -> "InventoryChainPlan":
        keys = [policy.key for policy in self.policies]
        if len(keys) != len(set(keys)):
            raise ValueError("one policy per SKU and location")
        suppliers = [item.supplier_ref for item in self.supplier_minimums or ()]
        if len(suppliers) != len(set(suppliers)):
            raise ValueError("one minimum per supplier")
        if not skip_digests(info) and self.plan_digest != sealed_digest(InventoryChainPlan, self, "plan_digest"):
            raise ValueError("plan_digest must commit the exact plan")
        return self

    def policy(self, sku_ref: str, location_ref: str) -> SkuPolicy | None:
        return next((item for item in self.policies if item.sku_ref == sku_ref and item.location_ref == location_ref), None)

    def minimum_for(self, supplier_ref: str) -> Decimal | None:
        return next((item.minimum_amount for item in self.supplier_minimums or () if item.supplier_ref == supplier_ref), None)


def compile_inventory_chain(company_ref: str, *, currency: str, policies: Sequence[Mapping[str, Any]], product_plan: Any = None, overrides: Mapping[str, Any] | None = None) -> InventoryChainPlan:
    raw: dict[str, Any] = {"company_ref": company_ref, "currency": str(currency).upper(), "policies": [dict(detached(item)) for item in policies], **dict(overrides or {})}
    if product_plan is not None:
        raw["product_plan_digest"] = str(dict(detached(product_plan)).get("plan_digest") or stable_digest(detached(product_plan)))
    return seal(InventoryChainPlan, raw, "plan_digest")


# --------------------------------------------------------------------------- #
# Receipts, ledger, lifecycle
# --------------------------------------------------------------------------- #


def _round_up(quantity: Decimal, case_size: Decimal | None) -> Decimal:
    """Whole cartons: the smallest multiple of the case that covers the quantity."""

    if case_size is None:
        return quantity.quantize(_QTY)
    return ((quantity / case_size).to_integral_value(rounding=ROUND_CEILING) * case_size).quantize(_QTY)


def _base_quantity(*, reorder_point: Decimal, safety_stock: Decimal, reorder_quantity: Decimal, case_size: Decimal | None, on_hand: Decimal, inbound: Decimal) -> Decimal:
    """What the policy orders on its own: nothing above the reorder point, else the larger of the reorder quantity and the gap, in whole cartons."""

    if on_hand + inbound > reorder_point:
        return Decimal("0").quantize(_QTY)
    return _round_up(max(reorder_quantity, reorder_point + safety_stock - on_hand - inbound), case_size)


class SupplierOrderLine(StrictModel):
    sku_ref: OpaqueRef
    location_ref: OpaqueRef
    on_hand: Decimal
    inbound: Decimal
    reorder_point: Decimal
    safety_stock: Decimal
    reorder_quantity: Decimal
    case_size: Decimal | None = None
    unit_cost: Decimal
    lead_time_days: int = Field(ge=0, le=365)
    base_quantity: Decimal
    quantity: Decimal
    expected_receipt_at: str

    @field_validator("on_hand", "inbound", "reorder_point", "safety_stock", "reorder_quantity", "case_size", "base_quantity", "quantity", mode="before")
    @classmethod
    def _quantities(cls, value: Any, info: ValidationInfo) -> Decimal | None:
        return None if value is None else _qty(value, field_name=str(info.field_name))

    @field_validator("unit_cost", mode="before")
    @classmethod
    def _cost(cls, value: Any) -> Decimal:
        return decimal_value(value, field_name="unit_cost")

    @property
    def key(self) -> str:
        return f"{self.sku_ref}@{self.location_ref}"


def _sized(lines: Sequence[Mapping[str, Any]], minimum: Decimal) -> list[tuple[Decimal, Decimal]]:
    """(base, final) quantity per line.  Under the minimum, cartons go one at a time to the line furthest below its own order level."""

    base = [_base_quantity(reorder_point=Decimal(str(line["reorder_point"])), safety_stock=Decimal(str(line["safety_stock"])), reorder_quantity=Decimal(str(line["reorder_quantity"])), case_size=None if line.get("case_size") is None else Decimal(str(line["case_size"])), on_hand=Decimal(str(line["on_hand"])), inbound=Decimal(str(line["inbound"]))) for line in lines]
    final = list(base)
    if not any(quantity > 0 for quantity in base):
        return list(zip(base, final))
    costs = [Decimal(str(line["unit_cost"])) for line in lines]
    amount = sum((quantity * cost for quantity, cost in zip(final, costs)), Decimal("0"))

    def cover(index: int) -> tuple[Decimal, str]:
        line = lines[index]
        level = Decimal(str(line["reorder_point"])) + Decimal(str(line["safety_stock"]))
        held = Decimal(str(line["on_hand"])) + Decimal(str(line["inbound"])) + final[index]
        return (held / level if level > 0 else Decimal("Infinity"), f"{line['sku_ref']}@{line['location_ref']}")

    for _ in range(MAX_TOP_UP_CARTONS):
        if amount >= minimum:
            break
        index = min(range(len(lines)), key=cover)
        step = Decimal(str(lines[index].get("case_size") or lines[index]["reorder_quantity"]))
        final[index] = (final[index] + step).quantize(_QTY)
        amount += step * costs[index]
    else:
        raise ValueError("the supplier minimum is out of reach of these positions")
    return list(zip(base, final))


class SupplierOrder(StrictModel):
    """One supplier's order across its positions at one instant: whole cartons, topped up to the supplier's minimum."""

    schema_id: str = Field(default=SUPPLIER_ORDER_SCHEMA, alias="schema")
    company_ref: OpaqueRef
    currency: CurrencyCode
    plan_digest: Sha256Digest
    supplier_ref: OpaqueRef
    as_of: str
    minimum_amount: Decimal
    lines: tuple[SupplierOrderLine, ...] = Field(min_length=1, max_length=2000)
    base_amount: Decimal
    amount: Decimal
    order_digest: Sha256Digest = GENESIS_DIGEST

    @field_validator("lines", mode="before")
    @classmethod
    def _lines(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @field_validator("as_of")
    @classmethod
    def _stamp(cls, value: str) -> str:
        return timestamp(value, field_name="as_of")

    @field_validator("minimum_amount", "base_amount", "amount", mode="before")
    @classmethod
    def _amounts(cls, value: Any, info: ValidationInfo) -> Decimal:
        return decimal_value(value, field_name=str(info.field_name))

    @model_validator(mode="after")
    def _guard(self, info: ValidationInfo) -> "SupplierOrder":
        keys = [line.key for line in self.lines]
        if len(keys) != len(set(keys)) or keys != sorted(keys):
            raise ValueError("one line per position, in position order")
        sized = _sized([line.to_dict() for line in self.lines], self.minimum_amount)
        for line, (base, final) in zip(self.lines, sized):
            if (line.base_quantity, line.quantity) != (base, final) or line.expected_receipt_at != add_days(self.as_of, line.lead_time_days):
                raise ValueError(f"{line.key} must carry the quantity the policy and the supplier minimum derive, arriving after its lead time")
        if self.base_amount != _money(sum((line.base_quantity * line.unit_cost for line in self.lines), Decimal("0"))) or self.amount != _money(sum((line.quantity * line.unit_cost for line in self.lines), Decimal("0"))):
            raise ValueError("base_amount and amount are the lines at their unit costs")
        if not any(line.quantity > 0 for line in self.lines):
            raise ValueError("an order buys something")
        if not skip_digests(info) and self.order_digest != sealed_digest(SupplierOrder, self, "order_digest"):
            raise ValueError("order_digest must commit the exact document")
        return self

    def line(self, sku_ref: str, location_ref: str) -> SupplierOrderLine | None:
        return next((item for item in self.lines if item.sku_ref == sku_ref and item.location_ref == location_ref), None)


class InvoicedSaleLine(StrictModel):
    """The units of one SKU invoiced at one instant: every invoice line that shares the timestamp, summed."""

    invoiced_at: str
    units: Decimal
    net_amount: Decimal
    invoices: int = Field(default=1, ge=1)

    @field_validator("invoiced_at")
    @classmethod
    def _stamp(cls, value: str) -> str:
        return timestamp(value, field_name="invoiced_at")

    @field_validator("units", mode="before")
    @classmethod
    def _units(cls, value: Any) -> Decimal:
        return _qty(value, field_name="units")

    @field_validator("net_amount", mode="before")
    @classmethod
    def _amount(cls, value: Any) -> Decimal:
        return decimal_value(value, field_name="net_amount")


class InvoicedSales(StrictModel):
    """One SKU's invoiced sales at one location over one window, sealed from a single host-lane read of the invoice lines."""

    schema_id: str = Field(default=INVOICED_SALES_SCHEMA, alias="schema")
    company_ref: OpaqueRef
    currency: CurrencyCode
    sku_ref: OpaqueRef
    location_ref: OpaqueRef
    batch_ref: OpaqueRef
    window_start: str
    window_end: str
    lines: tuple[InvoicedSaleLine, ...] = Field(min_length=1, max_length=MAX_INVOICED_SALE_LINES)
    units: Decimal
    net_amount: Decimal
    credit_lines: int = Field(default=0, ge=0)
    credited_units: Decimal = Field(default=Decimal("0"), validate_default=True)
    provenance: dict[str, Any]
    read_digest: Sha256Digest
    sales_digest: Sha256Digest = GENESIS_DIGEST

    @field_validator("lines", mode="before")
    @classmethod
    def _lines(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @field_validator("window_start", "window_end")
    @classmethod
    def _stamps(cls, value: str, info: ValidationInfo) -> str:
        return timestamp(value, field_name=str(info.field_name))

    @field_validator("units", "credited_units", mode="before")
    @classmethod
    def _quantities(cls, value: Any, info: ValidationInfo) -> Decimal:
        return _qty(value, field_name=str(info.field_name))

    @field_validator("net_amount", mode="before")
    @classmethod
    def _amount(cls, value: Any) -> Decimal:
        return decimal_value(value, field_name="net_amount")

    @model_validator(mode="after")
    def _guard(self, info: ValidationInfo) -> "InvoicedSales":
        if parsed(self.window_end) <= parsed(self.window_start):
            raise ValueError("window_end must follow window_start")
        stamps = [line.invoiced_at for line in self.lines]
        if any(parsed(later) <= parsed(earlier) for earlier, later in zip(stamps, stamps[1:])):
            raise ValueError("lines are one per instant, oldest first")
        if any(line.units <= 0 for line in self.lines) or not (parsed(self.window_start) <= parsed(stamps[0]) and parsed(stamps[-1]) < parsed(self.window_end)):
            raise ValueError("every line sells a positive quantity inside the window")
        if self.units != sum((line.units for line in self.lines), Decimal("0")).quantize(_QTY) or self.net_amount != _money(sum((line.net_amount for line in self.lines), Decimal("0"))):
            raise ValueError("units and net_amount are the sums of the lines")
        if str(self.provenance.get("output_digest")) != self.read_digest:
            raise ValueError("read_digest must be the digest the provenance seals")
        if not skip_digests(info) and self.sales_digest != sealed_digest(InvoicedSales, self, "sales_digest"):
            raise ValueError("sales_digest must commit the exact document")
        return self


class InventoryReceipt(StrictModel):
    evidence_refs: tuple[OpaqueRef, ...] = Field(default_factory=tuple, max_length=50)
    sku_ref: OpaqueRef | None = None
    location_ref: OpaqueRef | None = None
    on_hand: Decimal | None = None
    count_provenance: dict[str, Any] | None = None
    count_digest: Sha256Digest | None = None
    counted_at: str | None = None
    proposed_quantity: Decimal | None = None
    expected_receipt_at: str | None = None
    po_ref: OpaqueRef | None = None
    supplier_ref: OpaqueRef | None = None
    quantity: Decimal | None = None
    unit_price: Decimal | None = None
    amount: Decimal | None = None
    authorization_proof: dict[str, Any] | None = None
    received_quantity: Decimal | None = None
    received_at: str | None = None
    receiving_provenance: dict[str, Any] | None = None
    receiving_digest: Sha256Digest | None = None
    payable_source: dict[str, Any] | None = None
    payable_plan: dict[str, Any] | None = None
    freight_amount: Decimal | None = None
    duty_amount: Decimal | None = None
    settlement_source: dict[str, Any] | None = None
    settlement_plan: dict[str, Any] | None = None
    units_sold: Decimal | None = None
    batch_ref: OpaqueRef | None = None
    write_down_units: Decimal | None = None
    write_down_amount: Decimal | None = None
    restock_units: Decimal | None = None
    restock_source: Sha256Digest | None = None
    restock_condition: ShortText | None = None
    issue_units: Decimal | None = None
    issue_ref: OpaqueRef | None = None
    issue_purpose: ShortText | None = None
    issued_at: str | None = None
    invoiced_sales: dict[str, Any] | None = None
    supplier_order: dict[str, Any] | None = None
    ordered_at: str | None = None
    receipt_ref: OpaqueRef | None = None
    detail: BoundedText | None = None

    @field_validator("evidence_refs", mode="before")
    @classmethod
    def _sequences(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @field_validator("on_hand", "proposed_quantity", "quantity", "received_quantity", "units_sold", "write_down_units", "restock_units", "issue_units", mode="before")
    @classmethod
    def _quantities(cls, value: Any, info: ValidationInfo) -> Decimal | None:
        return None if value is None else _qty(value, field_name=str(info.field_name))

    @field_validator("unit_price", "amount", "freight_amount", "duty_amount", "write_down_amount", mode="before")
    @classmethod
    def _money(cls, value: Any, info: ValidationInfo) -> Decimal | None:
        return None if value is None else decimal_value(value, field_name=str(info.field_name))

    @field_validator("counted_at", "expected_receipt_at", "received_at", "ordered_at")
    @classmethod
    def _stamps(cls, value: str | None, info: ValidationInfo) -> str | None:
        return None if value is None else timestamp(value, field_name=str(info.field_name))


class StockIssue(StrictModel):
    issue_ref: OpaqueRef
    purpose: ShortText
    units: Decimal
    unit_cost: Decimal
    value: Decimal
    issued_at: str

    @field_validator("units", "unit_cost", mode="before")
    @classmethod
    def _numbers(cls, value: Any) -> Decimal:
        return Decimal(str(value))

    @field_validator("value", mode="before")
    @classmethod
    def _money(cls, value: Any) -> Decimal:
        return decimal_value(value, field_name="value")


class FurtherPurchase(StrictModel):
    """An order placed or adopted while the position's own purchase is still open."""

    po_ref: OpaqueRef
    source: Literal["ordered", "adopted"]
    quantity: Decimal
    unit_price: Decimal
    amount: Decimal
    ordered_at: str
    expected_receipt_at: str
    status: Literal["on_order", "received"] = "on_order"
    received_quantity: Decimal = Field(default=Decimal("0"), validate_default=True)
    received_at: str | None = None
    supplier_order_digest: str | None = None
    approval_ref: str | None = None

    @field_validator("quantity", "received_quantity", mode="before")
    @classmethod
    def _numbers(cls, value: Any, info: ValidationInfo) -> Decimal:
        return _dec(value, field_name=str(info.field_name), quantum=_QTY)

    @field_validator("unit_price", "amount", mode="before")
    @classmethod
    def _money(cls, value: Any, info: ValidationInfo) -> Decimal:
        return decimal_value(value, field_name=str(info.field_name))


class InventoryLedger(StrictModel):
    sku_ref: str | None = None
    location_ref: str | None = None
    supplier_ref: str | None = None
    unit_of_measure: str | None = None
    on_hand: Decimal = Field(default=Decimal("0"), validate_default=True)
    inbound: Decimal = Field(default=Decimal("0"), validate_default=True)
    avg_unit_cost: Decimal = Field(default=Decimal("0"), validate_default=True)
    stock_value: Decimal = Field(default=Decimal("0"), validate_default=True)
    reorder_point: Decimal = Field(default=Decimal("0"), validate_default=True)
    last_counted_at: str | None = None
    count_digests: tuple[str, ...] = Field(default_factory=tuple, max_length=400)
    proposed_quantity: Decimal = Field(default=Decimal("0"), validate_default=True)
    proposed_at: str | None = None
    expected_receipt_at: str | None = None
    po_ref: str | None = None
    committed_quantity: Decimal = Field(default=Decimal("0"), validate_default=True)
    committed_unit_price: Decimal = Field(default=Decimal("0"), validate_default=True)
    committed_amount: Decimal = Field(default=Decimal("0"), validate_default=True)
    committed_at: str | None = None
    purchase_approval_ref: str | None = None
    received_quantity: Decimal = Field(default=Decimal("0"), validate_default=True)
    received_at: str | None = None
    receiving_digests: tuple[str, ...] = Field(default_factory=tuple, max_length=400)
    landed_sources: tuple[str, ...] = Field(default_factory=tuple, max_length=400)
    landed_cost_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    freight_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    duty_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    purchases: int = Field(default=0, ge=0)
    cogs_sources: tuple[str, ...] = Field(default_factory=tuple, max_length=400)
    cogs_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    units_sold_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    last_cogs_amount: Decimal = Field(default=Decimal("0"), validate_default=True)
    last_cogs_units: Decimal = Field(default=Decimal("0"), validate_default=True)
    last_cogs_batch_ref: str | None = None
    last_cogs_at: str | None = None
    last_sale_at: str | None = None
    shrinkage_units: Decimal = Field(default=Decimal("0"), validate_default=True)
    shrinkage_value: Decimal = Field(default=Decimal("0"), validate_default=True)
    write_down_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    restock_sources: tuple[str, ...] = Field(default_factory=tuple, max_length=400)
    restocked_units_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    issues: tuple[StockIssue, ...] = Field(default_factory=tuple, max_length=400)
    issued_units_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    issued_value_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    oversold_units: Decimal = Field(default=Decimal("0"), validate_default=True)
    opening_basis: Literal["counted", "reconstructed"] | None = None
    sales_through: str | None = None
    invoiced_units_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    invoiced_revenue_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    past_receipt_refs: tuple[str, ...] = Field(default_factory=tuple, max_length=400)
    past_received_units_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    past_purchase_total: Decimal = Field(default=Decimal("0"), validate_default=True)
    adopted_purchase_refs: tuple[str, ...] = Field(default_factory=tuple, max_length=400)
    supplier_order_digest: str | None = None
    further_purchases: tuple[FurtherPurchase, ...] = Field(default_factory=tuple, max_length=MAX_FURTHER_PURCHASES)
    further_closed_refs: tuple[str, ...] = Field(default_factory=tuple, max_length=400)
    reconciliation_reason: str | None = None
    discontinue_reason: str | None = None
    outcome: Literal["open", "reconciliation_required", "discontinued"] = "open"

    @field_validator("count_digests", "receiving_digests", "landed_sources", "cogs_sources", "restock_sources", "past_receipt_refs", "adopted_purchase_refs", "further_purchases", "further_closed_refs", mode="before")
    @classmethod
    def _sequences(cls, value: object) -> object:
        return tuple(value) if isinstance(value, list) else value

    @field_validator("on_hand", "inbound", "reorder_point", "proposed_quantity", "committed_quantity", "received_quantity", "units_sold_total", "last_cogs_units", "shrinkage_units", "oversold_units", "restocked_units_total", "issued_units_total", "invoiced_units_total", "past_received_units_total", mode="before")
    @classmethod
    def _quantities(cls, value: Any, info: ValidationInfo) -> Decimal:
        return _dec(value, field_name=str(info.field_name), quantum=_QTY, allow_negative=True)

    @field_validator("stock_value", "committed_unit_price", "committed_amount", "landed_cost_total", "freight_total", "duty_total", "cogs_total", "last_cogs_amount", "shrinkage_value", "write_down_total", "issued_value_total", "invoiced_revenue_total", "past_purchase_total", mode="before")
    @classmethod
    def _money(cls, value: Any, info: ValidationInfo) -> Decimal:
        return decimal_value(value, field_name=str(info.field_name), allow_negative=True)

    @field_validator("avg_unit_cost", mode="before")
    @classmethod
    def _unit_cost(cls, value: Any) -> Decimal:
        return _dec(value, field_name="avg_unit_cost", quantum=Decimal("0.0001"))

    @property
    def available(self) -> Decimal:
        return self.on_hand + self.inbound

    def further(self, po_ref: str) -> FurtherPurchase | None:
        return next((item for item in self.further_purchases if item.po_ref == po_ref), None)


class InventoryEffectBoundary(StrictModel):
    sdk_candidate_only: Literal[True] = True
    persistence_written: Literal[False] = False
    purchase_order_sent: Literal[False] = False
    stock_adjusted_at_provider: Literal[False] = False
    provider_read: Literal[False] = False


def _money(value: Any) -> Decimal:
    return Decimal(str(value)).quantize(MONEY_QUANTUM)


def _revalue(data: dict[str, Any], on_hand: Decimal, value: Decimal) -> None:
    avg = (value / on_hand).quantize(Decimal("0.0001")) if on_hand > 0 else Decimal("0")
    data.update({"on_hand": str(on_hand.quantize(_QTY)), "stock_value": str(_money(value if on_hand > 0 else Decimal("0"))), "avg_unit_cost": str(avg)})


def _proposal(plan: InventoryChainPlan, policy: SkuPolicy, on_hand: Decimal, inbound: Decimal, now: str) -> tuple[Decimal, str]:
    gap = policy.reorder_point + policy.safety_stock - on_hand - inbound
    quantity = _round_up(max(policy.reorder_quantity, gap), policy.case_size)
    return quantity, add_days(now, policy.lead_time_days)


def _further(data: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [dict(item) for item in data.get("further_purchases", ())]


def _po_known(data: Mapping[str, Any], po_ref: str) -> bool:
    return po_ref == data.get("po_ref") or po_ref in data.get("adopted_purchase_refs", ()) or po_ref in data.get("past_receipt_refs", ()) or po_ref in data.get("further_closed_refs", ()) or any(item["po_ref"] == po_ref for item in _further(data))


def _order_line(plan: InventoryChainPlan, policy: SkuPolicy, data: Mapping[str, Any], raw: Any, on_hand: Decimal, inbound: Decimal, at: str) -> tuple[Decimal, str, str]:
    """This position's line in a sealed supplier order, held to the plan, the instant, the stock it saw, and the policy."""

    minimum = plan.minimum_for(policy.supplier_ref)
    try:
        order = SupplierOrder.model_validate(raw)
    except (ValueError, TypeError, KeyError) as exc:
        require(False, "ORDER_NOT_PROVEN", f"the supplier order must be sealed: {exc}"[:300])
        raise AssertionError from exc
    require(order.company_ref == plan.company_ref and order.currency == plan.currency and order.plan_digest == plan.plan_digest, "ORDER_SCOPE_MISMATCH", "the supplier order was sized under another plan")
    require(order.supplier_ref == policy.supplier_ref and order.minimum_amount == (minimum or Decimal("0")), "ORDER_SCOPE_MISMATCH", f"the order must be for {policy.supplier_ref} at the plan's minimum")
    require(order.as_of == at, "ORDER_STALE", f"the order was sized at {order.as_of}; propose at that instant or size it again")
    line = order.line(str(data["sku_ref"]), str(data["location_ref"]))
    require(line is not None, "POSITION_NOT_IN_ORDER", f"{data['sku_ref']} at {data['location_ref']} has no line in the supplier order")
    assert line is not None
    require((line.on_hand, line.inbound) == (on_hand.quantize(_QTY), inbound.quantize(_QTY)), "ORDER_STALE", f"the order saw {line.on_hand} on hand and {line.inbound} inbound; the position holds {on_hand} and {inbound}")
    require((line.reorder_point, line.safety_stock, line.reorder_quantity, line.case_size, line.unit_cost, line.lead_time_days) == (policy.reorder_point, policy.safety_stock, policy.reorder_quantity, policy.case_size, policy.standard_unit_cost, policy.lead_time_days), "ORDER_NOT_PROVEN", "the line does not carry this position's policy")
    require(line.quantity > 0, "NOTHING_ORDERED", f"the supplier order buys none of {data['sku_ref']}")
    return line.quantity, line.expected_receipt_at, order.order_digest


def _apply_inventory(plan: InventoryChainPlan, next_status: str, status: str, data: dict[str, Any], command: Any) -> tuple[str, dict[str, Any]]:
    r, event, at = command.receipt, command.event, command.occurred_at
    if event == "count":
        require(r.sku_ref is not None and r.location_ref is not None and r.on_hand is not None and r.count_provenance is not None and r.count_digest is not None and r.counted_at is not None, "COUNT_MISSING", "a count names the SKU, the location, the units on hand, the read provenance, its digest, and the count time")
        policy = plan.policy(str(r.sku_ref), str(r.location_ref))
        require(policy is not None, "SKU_UNPOLICED", f"{r.sku_ref} at {r.location_ref} has no policy in this plan")
        assert policy is not None and r.on_hand is not None
        require(str(dict(r.count_provenance or {}).get("output_digest")) == r.count_digest, "COUNT_NOT_BOUND", "the provenance does not seal this count")
        require(parsed(r.counted_at) <= parsed(at), "COUNT_FROM_FUTURE", "a count cannot post-date its recording")
        data.update({"sku_ref": r.sku_ref, "location_ref": r.location_ref, "supplier_ref": policy.supplier_ref, "unit_of_measure": policy.unit_of_measure, "reorder_point": str(policy.reorder_point), "last_counted_at": r.counted_at, "count_digests": [r.count_digest], "opening_basis": "reconstructed" if str(dict(r.count_provenance or {}).get("source_tool")) == STOCK_RECONSTRUCTION_TOOL else "counted"})
        _revalue(data, r.on_hand, r.on_hand * policy.standard_unit_cost)
        return next_status, data
    policy = plan.policy(str(data["sku_ref"]), str(data["location_ref"]))
    assert policy is not None
    on_hand, inbound = Decimal(str(data["on_hand"])), Decimal(str(data["inbound"]))
    value = Decimal(str(data["stock_value"]))
    if event == "propose_reorder":
        require(r.proposed_quantity is not None and r.expected_receipt_at is not None, "PROPOSAL_MISSING", "a reorder names the quantity and the expected receipt")
        minimum = plan.minimum_for(policy.supplier_ref)
        order_digest = None
        if r.supplier_order is not None:
            try:
                order = SupplierOrder.model_validate(r.supplier_order)
            except (ValueError, TypeError, KeyError) as exc:
                require(False, "ORDER_NOT_PROVEN", f"the supplier order must be sealed: {exc}"[:300])
                raise AssertionError from exc
            require(order.company_ref == plan.company_ref and order.currency == plan.currency and order.plan_digest == plan.plan_digest, "ORDER_SCOPE_MISMATCH", "the supplier order was sized under another plan")
            require(order.supplier_ref == policy.supplier_ref and order.minimum_amount == (minimum or Decimal("0")), "ORDER_SCOPE_MISMATCH", f"the order must be for {policy.supplier_ref} at the plan's minimum")
            require(order.as_of == at, "ORDER_STALE", f"the order was sized at {order.as_of}; propose at that instant or size it again")
            line = order.line(str(data["sku_ref"]), str(data["location_ref"]))
            require(line is not None, "POSITION_NOT_IN_ORDER", f"{data['sku_ref']} at {data['location_ref']} has no line in the supplier order")
            assert line is not None
            require((line.on_hand, line.inbound) == (on_hand.quantize(_QTY), inbound.quantize(_QTY)), "ORDER_STALE", f"the order saw {line.on_hand} on hand and {line.inbound} inbound; the position holds {on_hand} and {inbound}")
            require((line.reorder_point, line.safety_stock, line.reorder_quantity, line.case_size, line.unit_cost, line.lead_time_days) == (policy.reorder_point, policy.safety_stock, policy.reorder_quantity, policy.case_size, policy.standard_unit_cost, policy.lead_time_days), "ORDER_NOT_PROVEN", "the line does not carry this position's policy")
            require(line.quantity > 0, "NOTHING_ORDERED", f"the supplier order buys none of {data['sku_ref']}")
            quantity, expected, order_digest = line.quantity, line.expected_receipt_at, order.order_digest
        else:
            require(minimum is None, "MINIMUM_NOT_PROVEN", f"{policy.supplier_ref} has a minimum order of {minimum} {plan.currency}; size the whole order with supplier_order")
            require(on_hand + inbound <= policy.reorder_point, "ABOVE_REORDER_POINT", f"{on_hand + inbound} available is above the reorder point {policy.reorder_point}")
            quantity, expected = _proposal(plan, policy, on_hand, inbound, at)
        require(r.proposed_quantity == quantity and r.expected_receipt_at == expected, "PROPOSAL_NOT_DERIVED", f"the policy proposes {quantity} arriving {expected}; use reorder_proposal")
        data.update({"proposed_quantity": str(quantity), "proposed_at": at, "expected_receipt_at": expected, "supplier_order_digest": order_digest})
    elif event == "commit_purchase":
        require(r.po_ref is not None and r.supplier_ref is not None and r.quantity is not None and r.unit_price is not None and r.amount is not None, "PURCHASE_MISSING", "a purchase names the order, the supplier, the quantity, the unit price, and the amount")
        assert r.quantity is not None and r.unit_price is not None and r.amount is not None
        require(r.supplier_ref == policy.supplier_ref, "SUPPLIER_MISMATCH", f"{data['sku_ref']} is sourced from {policy.supplier_ref}, not {r.supplier_ref}")
        require(r.quantity == Decimal(str(data["proposed_quantity"])), "PURCHASE_QUANTITY_MISMATCH", f"the proposal was {data['proposed_quantity']} units")
        require(r.unit_price > 0 and r.amount == _money(r.quantity * r.unit_price), "PURCHASE_AMOUNT_MISMATCH", "the amount is the quantity at the unit price")
        approval_ref = None
        if plan.require_purchase_authority:
            require(r.authorization_proof is not None, "PURCHASE_NOT_AUTHORIZED", f"committing {r.amount} {plan.currency} to {policy.supplier_ref} needs commitment authority", "await_approval")
            from lightbulb.authority_matrix import require_authorization_proof
            proof = require_authorization_proof(r.authorization_proof, category="commitment", amount=r.amount, currency=plan.currency, command=command, plan_digest=plan.plan_digest, company_ref=plan.company_ref)
            require(proof.engine == INVENTORY_KIND, "APPROVAL_TRANSITION_MISMATCH", "the proof authorizes another engine")
            approval_ref = proof.approval_task_id
        data.update({"po_ref": r.po_ref, "committed_quantity": str(r.quantity), "committed_unit_price": str(r.unit_price), "committed_amount": str(r.amount), "committed_at": at, "inbound": str((inbound + r.quantity).quantize(_QTY)), "purchase_approval_ref": approval_ref, "purchases": int(data.get("purchases", 0)) + 1})
    elif event == "receive":
        require(r.received_quantity is not None and r.received_at is not None and r.receiving_provenance is not None and r.receiving_digest is not None and r.po_ref is not None, "RECEIPT_MISSING", "a goods receipt names the order, the units, the time, the read provenance, and its digest")
        assert r.received_quantity is not None and r.received_at is not None
        require(r.po_ref == data.get("po_ref"), "PURCHASE_MISMATCH", f"the receipt is for {r.po_ref}; the open purchase is {data.get('po_ref')}")
        require(str(dict(r.receiving_provenance or {}).get("output_digest")) == r.receiving_digest, "RECEIPT_NOT_BOUND", "the provenance does not seal this goods receipt")
        require(r.receiving_digest not in data.get("receiving_digests", ()), "RECEIPT_ALREADY_APPLIED", "this goods receipt was already applied")
        committed = Decimal(str(data["committed_quantity"]))
        require(0 < r.received_quantity <= committed, "RECEIPT_QUANTITY_INVALID", f"received {r.received_quantity}; the order was for {committed}")
        late_by = (parsed(r.received_at) - parsed(str(data["expected_receipt_at"]))).days
        require(late_by <= plan.late_receipt_tolerance_days, "RECEIPT_LATE", f"the goods arrived {late_by} days after the expected receipt; confirm the order before costing it", "manual_reconciliation")
        require(parsed(str(data["committed_at"])) <= parsed(r.received_at) <= parsed(at), "RECEIPT_TIME_INVALID", "goods are received after the purchase and before the recording")
        unit_price = Decimal(str(data["committed_unit_price"]))
        provisional = r.received_quantity * unit_price
        _revalue(data, on_hand + r.received_quantity, value + provisional)
        data.update({"inbound": str((inbound - committed).quantize(_QTY)), "received_quantity": str(r.received_quantity), "received_at": r.received_at, "receiving_digests": [*data.get("receiving_digests", ()), r.receiving_digest]})
    elif event == "record_landed_cost":
        require(r.payable_source is not None and r.payable_plan is not None, "BILL_NOT_PROVEN", "landed cost requires the supplier's replayed payable case and its plan, not a typed total")
        from lightbulb.payables_chain import PAYABLES_CHAIN_LIFECYCLE
        try:
            bill_plan, bill = PAYABLES_CHAIN_LIFECYCLE.bind(r.payable_plan, r.payable_source)
        except (ValueError, TypeError, KeyError) as exc:
            require(False, "BILL_NOT_PROVEN", f"the payable must replay against its exact plan: {exc}"[:300])
            raise AssertionError from exc
        require(bill_plan.company_ref == plan.company_ref and bill.scope.currency == plan.currency, "BILL_SCOPE_MISMATCH", "the bill belongs to another company or currency")
        require(bill.status in COSTABLE_PAYABLE_STATUSES, "BILL_NOT_APPROVED", f"the payable case is {bill.status}; only an approved bill costs stock")
        require(str(bill.ledger.supplier_ref) == policy.supplier_ref, "SUPPLIER_MISMATCH", f"the bill is from {bill.ledger.supplier_ref}, not {policy.supplier_ref}")
        require(bill.state_digest not in data.get("landed_sources", ()), "BILL_ALREADY_COSTED", "this bill already costed stock")
        require(parsed(bill.transition_history[-1].command.occurred_at) <= parsed(at), "BILL_FROM_FUTURE", "the bill cannot come from the future")
        received = Decimal(str(data["received_quantity"]))
        expected_bill = _money(received * Decimal(str(data["committed_unit_price"])))
        bill_amount = _money(bill.ledger.amount)
        require(bill_amount == expected_bill, "BILL_PO_MISMATCH", f"the bill is {bill_amount}; {received} units at {data['committed_unit_price']} is {expected_bill}", "manual_reconciliation")
        freight, duty = _money(r.freight_amount or 0), _money(r.duty_amount or 0)
        require(freight >= 0 and duty >= 0, "LANDED_COST_INVALID", "freight and duty are never negative")
        landed = bill_amount + freight + duty
        provisional = _money(received * Decimal(str(data["committed_unit_price"])))
        _revalue(data, on_hand, value - provisional + landed)
        data.update({"landed_sources": [*data.get("landed_sources", ()), bill.state_digest], "landed_cost_total": str(_money(Decimal(str(data["landed_cost_total"])) + landed)), "freight_total": str(_money(Decimal(str(data["freight_total"])) + freight)), "duty_total": str(_money(Decimal(str(data["duty_total"])) + duty)), "po_ref": None, "committed_quantity": "0", "committed_unit_price": "0", "committed_amount": "0", "received_quantity": "0", "proposed_quantity": "0", "expected_receipt_at": None})
    elif event == "recognise_cogs":
        require(r.settlement_source is not None and r.settlement_plan is not None and r.units_sold is not None and r.batch_ref is not None, "BATCH_NOT_PROVEN", "cost of goods sold requires the replayed settlement batch, its plan, the units, and the batch ref")
        assert r.units_sold is not None
        from lightbulb.storefront_settlement_chain import STOREFRONT_SETTLEMENT_LIFECYCLE
        try:
            batch_plan, batch = STOREFRONT_SETTLEMENT_LIFECYCLE.bind(r.settlement_plan, r.settlement_source)
        except (ValueError, TypeError, KeyError) as exc:
            require(False, "BATCH_NOT_PROVEN", f"the batch must replay against its exact plan: {exc}"[:300])
            raise AssertionError from exc
        require(batch_plan.company_ref == plan.company_ref and batch.scope.currency == plan.currency, "BATCH_SCOPE_MISMATCH", "the batch belongs to another company or currency")
        require(batch.status in SETTLED_BATCH_STATUSES, "BATCH_NOT_SETTLED", f"the batch is {batch.status}; only settled sales cost stock")
        require(batch.scope.entity_ref == r.batch_ref, "BATCH_MISMATCH", "the batch ref must be the replayed batch's entity")
        require(batch.state_digest not in data.get("cogs_sources", ()), "BATCH_ALREADY_COSTED", "this batch already costed this position")
        require(parsed(batch.transition_history[-1].command.occurred_at) <= parsed(at), "BATCH_FROM_FUTURE", "the batch cannot come from the future")
        line = next((item for item in batch.ledger.sku_lines if str(item.sku_ref) == str(data["sku_ref"])), None)
        require(line is not None, "SKU_NOT_IN_BATCH", f"{data['sku_ref']} sold no units in {r.batch_ref}")
        assert line is not None
        require(r.units_sold == Decimal(line.units).quantize(_QTY), "UNITS_NOT_DERIVED", f"the batch sold {line.units} units of {data['sku_ref']}")
        avg = Decimal(str(data["avg_unit_cost"]))
        sold = r.units_sold
        sold_at = str(batch.ledger.window_end or batch.transition_history[-1].command.occurred_at)
        if sold > on_hand:
            cogs = _money(on_hand * avg)
            data.update({"oversold_units": str((sold - on_hand).quantize(_QTY)), "reconciliation_reason": f"{r.batch_ref} sold {sold} units but only {on_hand} were held", "outcome": "reconciliation_required", "cogs_sources": [*data.get("cogs_sources", ()), batch.state_digest], "cogs_total": str(_money(Decimal(str(data["cogs_total"])) + cogs)), "units_sold_total": str((Decimal(str(data["units_sold_total"])) + sold).quantize(_QTY)), "last_cogs_amount": str(cogs), "last_cogs_units": str(sold), "last_cogs_batch_ref": r.batch_ref, "last_cogs_at": sold_at, "last_sale_at": sold_at})
            _revalue(data, Decimal("0"), Decimal("0"))
            return "reconciliation_required", data
        cogs = _money(sold * avg)
        _revalue(data, on_hand - sold, value - sold * avg)
        data.update({"cogs_sources": [*data.get("cogs_sources", ()), batch.state_digest], "cogs_total": str(_money(Decimal(str(data["cogs_total"])) + cogs)), "units_sold_total": str((Decimal(str(data["units_sold_total"])) + sold).quantize(_QTY)), "last_cogs_amount": str(cogs), "last_cogs_units": str(sold), "last_cogs_batch_ref": r.batch_ref, "last_cogs_at": sold_at, "last_sale_at": sold_at})
    elif event == "recount":
        require(r.on_hand is not None and r.count_provenance is not None and r.count_digest is not None and r.counted_at is not None, "COUNT_MISSING", "a recount carries the units, the read provenance, its digest, and the count time")
        assert r.on_hand is not None and r.counted_at is not None
        require(str(dict(r.count_provenance or {}).get("output_digest")) == r.count_digest, "COUNT_NOT_BOUND", "the provenance does not seal this count")
        require(r.count_digest not in data.get("count_digests", ()), "COUNT_ALREADY_APPLIED", "this count was already applied")
        require(str(dict(r.count_provenance or {}).get("source_tool")) != STOCK_RECONSTRUCTION_TOOL, "COUNT_NOT_A_COUNT", "a reconstructed level can open a position's history; only a real count corrects one")
        require(parsed(str(data.get("last_counted_at") or at)) <= parsed(r.counted_at) <= parsed(at), "COUNT_TIME_INVALID", "a recount follows the last count and precedes its recording")
        variance = (r.on_hand - on_hand).quantize(_QTY)
        avg = Decimal(str(data["avg_unit_cost"]))
        data.update({"last_counted_at": r.counted_at, "count_digests": [*data.get("count_digests", ()), r.count_digest]})
        if variance < 0:
            data.update({"shrinkage_units": str((Decimal(str(data["shrinkage_units"])) - variance).quantize(_QTY)), "shrinkage_value": str(_money(Decimal(str(data["shrinkage_value"])) - variance * avg))})
        _revalue(data, r.on_hand, value + variance * avg)
        tolerance = (on_hand * plan.count_variance_tolerance_percent / _HUNDRED) if on_hand > 0 else Decimal("0")
        if abs(variance) > tolerance and variance != 0:
            data.update({"reconciliation_reason": f"recount moved {data['sku_ref']} by {variance} units against a tolerance of {tolerance.quantize(_QTY)}: {str(command.reason)[:200]}", "outcome": "reconciliation_required"})
            return "reconciliation_required", data
    elif event == "write_down":
        require(r.write_down_amount is not None and r.write_down_amount > 0, "WRITE_DOWN_MISSING", "a write-down names a positive amount")
        assert r.write_down_amount is not None
        units = r.write_down_units or Decimal("0")
        require(units <= on_hand and _money(r.write_down_amount) <= _money(value), "WRITE_DOWN_EXCEEDS_STOCK", "a write-down cannot exceed the units or the value held")
        _revalue(data, on_hand - units, value - r.write_down_amount)
        data.update({"write_down_total": str(_money(Decimal(str(data["write_down_total"])) + r.write_down_amount))})
    elif event == "restock":
        require(r.restock_units is not None and r.restock_units > 0 and r.restock_source is not None and r.restock_condition is not None, "RESTOCK_MISSING", "a restock names the units, the fulfilment state digest they came from, and their condition")
        assert r.restock_units is not None
        require(r.restock_condition == "resaleable", "RESTOCK_NOT_RESALEABLE", f"{r.restock_condition} units do not return to saleable stock; write them down instead")
        require(r.restock_source not in data.get("restock_sources", ()), "RESTOCK_ALREADY_APPLIED", "this return already restocked the position")
        avg = Decimal(str(data["avg_unit_cost"])) if Decimal(str(data["avg_unit_cost"])) > 0 else policy.standard_unit_cost
        _revalue(data, on_hand + r.restock_units, value + r.restock_units * avg)
        data.update({"restock_sources": [*data.get("restock_sources", ()), r.restock_source], "restocked_units_total": str((Decimal(str(data["restocked_units_total"])) + r.restock_units).quantize(_QTY))})
    elif event == "issue":
        require(r.issue_units is not None and r.issue_units > 0 and r.issue_ref is not None and r.issue_purpose is not None and r.issued_at is not None, "ISSUE_MISSING", "an issue names the units, what they were issued to, why, and when")
        assert r.issue_units is not None
        require(r.issue_units <= on_hand, "ISSUE_EXCEEDS_STOCK", f"{r.issue_units} units requested; {on_hand} held")
        require(all(str(r.issue_ref) != item["issue_ref"] for item in data.get("issues", ())), "ISSUE_ALREADY_APPLIED", f"{r.issue_ref} already drew stock from this position")
        require(parsed(str(r.issued_at)) <= parsed(at), "ISSUE_FROM_FUTURE", "an issue cannot come from the future")
        avg = Decimal(str(data["avg_unit_cost"]))
        issue_value = _money(r.issue_units * avg)
        record = StockIssue(issue_ref=str(r.issue_ref), purpose=str(r.issue_purpose), units=r.issue_units.quantize(_QTY), unit_cost=avg, value=issue_value, issued_at=str(r.issued_at)).to_dict()
        _revalue(data, on_hand - r.issue_units, value - r.issue_units * avg)
        data.update({"issues": [*[dict(item) for item in data.get("issues", ())], record], "issued_units_total": str((Decimal(str(data["issued_units_total"])) + r.issue_units).quantize(_QTY)), "issued_value_total": str(_money(Decimal(str(data["issued_value_total"])) + issue_value))})
    elif event == "adopt_open_purchase":
        require(r.po_ref is not None and r.supplier_ref is not None and r.quantity is not None and r.unit_price is not None and r.amount is not None and r.ordered_at is not None and r.expected_receipt_at is not None and r.receiving_provenance is not None and r.receiving_digest is not None, "OPEN_PURCHASE_MISSING", "an open purchase names the order, the supplier, the quantity still to come, the unit price, the amount, the order date, the expected receipt, the read provenance, and its digest; use open_purchase_receipt")
        assert r.quantity is not None and r.unit_price is not None and r.amount is not None and r.ordered_at is not None and r.expected_receipt_at is not None
        prov = dict(r.receiving_provenance or {})
        require(str(prov.get("output_digest")) == r.receiving_digest and str(prov.get("source_tool", "")) in PURCHASE_HISTORY_TOOLS, "OPEN_PURCHASE_NOT_BOUND", "the provenance does not seal this purchase read")
        require(r.supplier_ref == policy.supplier_ref, "SUPPLIER_MISMATCH", f"{data['sku_ref']} is sourced from {policy.supplier_ref}, not {r.supplier_ref}")
        require(not _po_known(data, str(r.po_ref)), "PURCHASE_ALREADY_ADOPTED", f"{r.po_ref} was already taken into this position")
        require(r.quantity > 0 and r.unit_price > 0 and r.amount == _money(r.quantity * r.unit_price), "PURCHASE_AMOUNT_MISMATCH", "an open purchase has a positive quantity still to come and its amount is that quantity at the unit price")
        require(parsed(r.ordered_at) <= parsed(at) and parsed(r.expected_receipt_at) >= parsed(r.ordered_at), "PURCHASE_TIME_INVALID", "an open purchase was placed before it is adopted and is expected after it was placed")
        require(not plan.require_purchase_authority, "PURCHASE_NOT_AUTHORIZED", "this plan commits purchases under authority; an order placed outside it is reconciled by a human", "manual_reconciliation")
        if status != "counted":
            # the position's own purchase is still open: this order is carried beside it
            records = _further(data)
            require(len(records) < MAX_FURTHER_PURCHASES, "TOO_MANY_OPEN_PURCHASES", f"a position holds at most {MAX_FURTHER_PURCHASES} further open purchases")
            record = FurtherPurchase(po_ref=str(r.po_ref), source="adopted", quantity=r.quantity, unit_price=r.unit_price, amount=r.amount, ordered_at=r.ordered_at, expected_receipt_at=r.expected_receipt_at).to_dict()
            data.update({"further_purchases": [*records, record], "inbound": str((inbound + r.quantity).quantize(_QTY)), "purchases": int(data.get("purchases", 0)) + 1, "adopted_purchase_refs": [*data.get("adopted_purchase_refs", ()), str(r.po_ref)]})
            return next_status, data
        data.update({"po_ref": r.po_ref, "proposed_quantity": str(r.quantity), "proposed_at": r.ordered_at, "expected_receipt_at": r.expected_receipt_at, "committed_quantity": str(r.quantity), "committed_unit_price": str(r.unit_price), "committed_amount": str(r.amount), "committed_at": r.ordered_at, "inbound": str((inbound + r.quantity).quantize(_QTY)), "purchase_approval_ref": None, "purchases": int(data.get("purchases", 0)) + 1, "adopted_purchase_refs": [*data.get("adopted_purchase_refs", ()), str(r.po_ref)]})
    elif event == "invoice_sale":
        require(r.invoiced_sales is not None and r.units_sold is not None and r.batch_ref is not None, "SALES_NOT_PROVEN", "invoiced sales require the sealed invoiced-sales document, the units, and the batch ref; use invoiced_sale_receipt")
        assert r.units_sold is not None
        try:
            sales = InvoicedSales.model_validate(r.invoiced_sales)
        except (ValueError, TypeError, KeyError) as exc:
            require(False, "SALES_NOT_PROVEN", f"the invoiced-sales document must be sealed: {exc}"[:300])
            raise AssertionError from exc
        require(sales.company_ref == plan.company_ref and sales.currency == plan.currency, "SALES_SCOPE_MISMATCH", "the invoiced sales belong to another company or currency")
        require(sales.sku_ref == data["sku_ref"] and sales.location_ref == data["location_ref"], "SALES_POSITION_MISMATCH", f"the invoiced sales are for {sales.sku_ref} at {sales.location_ref}, not this position")
        require(str(sales.provenance.get("source_tool", "")) in INVOICE_TOOLS and str(sales.provenance.get("lane", "")) in ("host_read", "governed_read"), "SALES_NOT_PROVEN", f"invoice lines arrive as a host-lane read from {sorted(INVOICE_TOOLS)}")
        require(sales.batch_ref == r.batch_ref and r.units_sold == sales.units, "UNITS_NOT_DERIVED", f"{sales.batch_ref} invoiced {sales.units} units of {data['sku_ref']}")
        require(sales.sales_digest not in data.get("cogs_sources", ()), "SALES_ALREADY_COSTED", "these invoiced sales already costed this position")
        require(parsed(sales.window_end) <= parsed(at), "SALES_FROM_FUTURE", "the sales window cannot close after its recording")
        fence = max((parsed(str(stamp)) for stamp in (data.get("last_counted_at"), data.get("sales_through")) if stamp), default=None)
        require(fence is None or parsed(sales.window_start) >= fence, "SALES_WINDOW_OVERLAP", f"the window opens {sales.window_start}; sales up to the last count or the last costed window ({data.get('sales_through') or data.get('last_counted_at')}) are already in the position")
        avg = Decimal(str(data["avg_unit_cost"]))
        sold = sales.units
        sold_at = sales.lines[-1].invoiced_at
        shared = {"cogs_sources": [*data.get("cogs_sources", ()), sales.sales_digest], "units_sold_total": str((Decimal(str(data["units_sold_total"])) + sold).quantize(_QTY)), "last_cogs_units": str(sold), "last_cogs_batch_ref": r.batch_ref, "last_cogs_at": sold_at, "last_sale_at": sold_at, "sales_through": sales.window_end, "invoiced_units_total": str((Decimal(str(data["invoiced_units_total"])) + sold).quantize(_QTY)), "invoiced_revenue_total": str(_money(Decimal(str(data["invoiced_revenue_total"])) + sales.net_amount))}
        if sold > on_hand:
            cogs = _money(on_hand * avg)
            data.update({**shared, "oversold_units": str((sold - on_hand).quantize(_QTY)), "reconciliation_reason": f"{r.batch_ref} invoiced {sold} units but only {on_hand} were held", "outcome": "reconciliation_required", "cogs_total": str(_money(Decimal(str(data["cogs_total"])) + cogs)), "last_cogs_amount": str(cogs)})
            _revalue(data, Decimal("0"), Decimal("0"))
            return "reconciliation_required", data
        cogs = _money(sold * avg)
        _revalue(data, on_hand - sold, value - sold * avg)
        data.update({**shared, "cogs_total": str(_money(Decimal(str(data["cogs_total"])) + cogs)), "last_cogs_amount": str(cogs)})
    elif event == "record_past_purchase":
        require(r.po_ref is not None and r.supplier_ref is not None and r.quantity is not None and r.unit_price is not None and r.amount is not None and r.ordered_at is not None and r.received_quantity is not None and r.received_at is not None and r.receiving_provenance is not None and r.receiving_digest is not None, "PAST_PURCHASE_MISSING", "a past purchase names the order, the supplier, the quantity, the unit price, the amount, the order date, the units received, the receipt date, the read provenance, and its digest; use past_purchase_receipt")
        assert r.quantity is not None and r.unit_price is not None and r.amount is not None and r.ordered_at is not None and r.received_quantity is not None and r.received_at is not None
        prov = dict(r.receiving_provenance or {})
        require(str(prov.get("output_digest")) == r.receiving_digest and str(prov.get("source_tool", "")) in PURCHASE_HISTORY_TOOLS, "PAST_PURCHASE_NOT_BOUND", "the provenance does not seal this purchase history read")
        require(r.supplier_ref == policy.supplier_ref, "SUPPLIER_MISMATCH", f"{data['sku_ref']} is sourced from {policy.supplier_ref}, not {r.supplier_ref}")
        key = str(r.receipt_ref or r.po_ref)
        require(key not in data.get("past_receipt_refs", ()), "PAST_RECEIPT_ALREADY_APPLIED", f"{key} already added stock to this position")
        require(r.po_ref != data.get("po_ref"), "PURCHASE_STILL_OPEN", f"{r.po_ref} is this position's open purchase; receive it instead")
        require(r.quantity > 0 and r.received_quantity > 0 and r.unit_price > 0 and r.amount == _money(r.quantity * r.unit_price), "PURCHASE_AMOUNT_MISMATCH", "a past purchase orders and receives a positive quantity and its amount is the quantity at the unit price")
        require(parsed(r.ordered_at) <= parsed(r.received_at) <= parsed(at), "RECEIPT_TIME_INVALID", "goods are received after the order and before the recording")
        require(r.expected_receipt_at is None or parsed(r.expected_receipt_at) >= parsed(r.ordered_at), "RECEIPT_TIME_INVALID", "the expected receipt follows the order")
        require(parsed(r.received_at) >= parsed(str(data.get("last_counted_at") or r.received_at)), "RECEIPT_BEFORE_COUNT", f"goods received before the last count ({data.get('last_counted_at')}) are already in it")
        _revalue(data, on_hand + r.received_quantity, value + r.received_quantity * r.unit_price)
        data.update({"past_receipt_refs": [*data.get("past_receipt_refs", ()), key], "past_received_units_total": str((Decimal(str(data["past_received_units_total"])) + r.received_quantity).quantize(_QTY)), "past_purchase_total": str(_money(Decimal(str(data["past_purchase_total"])) + r.received_quantity * r.unit_price))})
    elif event == "order_again":
        require(r.po_ref is not None and r.supplier_ref is not None and r.quantity is not None and r.unit_price is not None and r.amount is not None and r.expected_receipt_at is not None, "PURCHASE_MISSING", "a further purchase names the order, the supplier, the quantity, the unit price, the amount, and the expected receipt; use further_purchase_receipt")
        assert r.quantity is not None and r.unit_price is not None and r.amount is not None
        require(r.supplier_ref == policy.supplier_ref, "SUPPLIER_MISMATCH", f"{data['sku_ref']} is sourced from {policy.supplier_ref}, not {r.supplier_ref}")
        require(not _po_known(data, str(r.po_ref)), "PURCHASE_ALREADY_KNOWN", f"{r.po_ref} is already an order of this position")
        records = _further(data)
        require(len(records) < MAX_FURTHER_PURCHASES, "TOO_MANY_OPEN_PURCHASES", f"a position holds at most {MAX_FURTHER_PURCHASES} further open purchases")
        order_digest = None
        if r.supplier_order is not None:
            quantity, expected, order_digest = _order_line(plan, policy, data, r.supplier_order, on_hand, inbound, at)
        else:
            require(plan.minimum_for(policy.supplier_ref) is None, "MINIMUM_NOT_PROVEN", f"{policy.supplier_ref} has a minimum order; size the whole order with supplier_order")
            require(on_hand + inbound <= policy.reorder_point, "ABOVE_REORDER_POINT", f"{on_hand + inbound} on hand and on the way is above the reorder point {policy.reorder_point}")
            quantity, expected = _proposal(plan, policy, on_hand, inbound, at)
        require(r.quantity == quantity and r.expected_receipt_at == expected, "PROPOSAL_NOT_DERIVED", f"the policy orders {quantity} arriving {expected}; use further_purchase_receipt")
        require(r.unit_price > 0 and r.amount == _money(r.quantity * r.unit_price), "PURCHASE_AMOUNT_MISMATCH", "the amount is the quantity at the unit price")
        approval_ref = None
        if plan.require_purchase_authority:
            require(r.authorization_proof is not None, "PURCHASE_NOT_AUTHORIZED", f"committing {r.amount} {plan.currency} to {policy.supplier_ref} needs commitment authority", "await_approval")
            from lightbulb.authority_matrix import require_authorization_proof
            proof = require_authorization_proof(r.authorization_proof, category="commitment", amount=r.amount, currency=plan.currency, command=command, plan_digest=plan.plan_digest, company_ref=plan.company_ref)
            require(proof.engine == INVENTORY_KIND, "APPROVAL_TRANSITION_MISMATCH", "the proof authorizes another engine")
            approval_ref = proof.approval_task_id
        record = FurtherPurchase(po_ref=str(r.po_ref), source="ordered", quantity=quantity, unit_price=r.unit_price, amount=r.amount, ordered_at=at, expected_receipt_at=expected, supplier_order_digest=order_digest, approval_ref=approval_ref).to_dict()
        data.update({"further_purchases": [*records, record], "inbound": str((inbound + quantity).quantize(_QTY)), "purchases": int(data.get("purchases", 0)) + 1})
    elif event == "receive_further":
        require(r.received_quantity is not None and r.received_at is not None and r.receiving_provenance is not None and r.receiving_digest is not None and r.po_ref is not None, "RECEIPT_MISSING", "a goods receipt names the order, the units, the time, the read provenance, and its digest")
        assert r.received_quantity is not None and r.received_at is not None
        records = _further(data)
        record = next((item for item in records if item["po_ref"] == str(r.po_ref)), None)
        require(record is not None and record["status"] == "on_order", "PURCHASE_MISMATCH", f"{r.po_ref} is not a further purchase still on order for this position")
        assert record is not None
        require(str(dict(r.receiving_provenance or {}).get("output_digest")) == r.receiving_digest, "RECEIPT_NOT_BOUND", "the provenance does not seal this goods receipt")
        require(r.receiving_digest not in data.get("receiving_digests", ()), "RECEIPT_ALREADY_APPLIED", "this goods receipt was already applied")
        committed = Decimal(str(record["quantity"]))
        require(0 < r.received_quantity <= committed, "RECEIPT_QUANTITY_INVALID", f"received {r.received_quantity}; the order was for {committed}")
        late_by = (parsed(r.received_at) - parsed(str(record["expected_receipt_at"]))).days
        require(late_by <= plan.late_receipt_tolerance_days, "RECEIPT_LATE", f"the goods arrived {late_by} days after the expected receipt; confirm the order before costing it", "manual_reconciliation")
        require(parsed(str(record["ordered_at"])) <= parsed(r.received_at) <= parsed(at), "RECEIPT_TIME_INVALID", "goods are received after the purchase and before the recording")
        _revalue(data, on_hand + r.received_quantity, value + r.received_quantity * Decimal(str(record["unit_price"])))
        record.update({"status": "received", "received_quantity": str(r.received_quantity), "received_at": r.received_at})
        data.update({"further_purchases": records, "inbound": str((inbound - committed).quantize(_QTY)), "receiving_digests": [*data.get("receiving_digests", ()), r.receiving_digest]})
    elif event == "record_further_landed_cost":
        require(r.po_ref is not None and r.payable_source is not None and r.payable_plan is not None, "BILL_NOT_PROVEN", "landed cost requires the order, the supplier's replayed payable case and its plan, not a typed total")
        records = _further(data)
        record = next((item for item in records if item["po_ref"] == str(r.po_ref)), None)
        require(record is not None and record["status"] == "received", "PURCHASE_MISMATCH", f"{r.po_ref} is not a further purchase whose goods have been received")
        assert record is not None
        from lightbulb.payables_chain import PAYABLES_CHAIN_LIFECYCLE
        try:
            bill_plan, bill = PAYABLES_CHAIN_LIFECYCLE.bind(r.payable_plan, r.payable_source)
        except (ValueError, TypeError, KeyError) as exc:
            require(False, "BILL_NOT_PROVEN", f"the payable must replay against its exact plan: {exc}"[:300])
            raise AssertionError from exc
        require(bill_plan.company_ref == plan.company_ref and bill.scope.currency == plan.currency, "BILL_SCOPE_MISMATCH", "the bill belongs to another company or currency")
        require(bill.status in COSTABLE_PAYABLE_STATUSES, "BILL_NOT_APPROVED", f"the payable case is {bill.status}; only an approved bill costs stock")
        require(str(bill.ledger.supplier_ref) == policy.supplier_ref, "SUPPLIER_MISMATCH", f"the bill is from {bill.ledger.supplier_ref}, not {policy.supplier_ref}")
        require(bill.state_digest not in data.get("landed_sources", ()), "BILL_ALREADY_COSTED", "this bill already costed stock")
        require(parsed(bill.transition_history[-1].command.occurred_at) <= parsed(at), "BILL_FROM_FUTURE", "the bill cannot come from the future")
        received = Decimal(str(record["received_quantity"]))
        provisional = _money(received * Decimal(str(record["unit_price"])))
        bill_amount = _money(bill.ledger.amount)
        require(bill_amount == provisional, "BILL_PO_MISMATCH", f"the bill is {bill_amount}; {received} units at {record['unit_price']} is {provisional}", "manual_reconciliation")
        freight, duty = _money(r.freight_amount or 0), _money(r.duty_amount or 0)
        require(freight >= 0 and duty >= 0, "LANDED_COST_INVALID", "freight and duty are never negative")
        landed = bill_amount + freight + duty
        _revalue(data, on_hand, value - provisional + landed)
        data.update({"further_purchases": [item for item in records if item["po_ref"] != str(r.po_ref)], "further_closed_refs": [*data.get("further_closed_refs", ()), str(r.po_ref)], "landed_sources": [*data.get("landed_sources", ()), bill.state_digest], "landed_cost_total": str(_money(Decimal(str(data["landed_cost_total"])) + landed)), "freight_total": str(_money(Decimal(str(data["freight_total"])) + freight)), "duty_total": str(_money(Decimal(str(data["duty_total"])) + duty))})
    elif event == "discontinue":
        data.update({"discontinue_reason": str(command.reason)[:300], "outcome": "discontinued"})
    return next_status, data


INVENTORY_LIFECYCLE = LifecycleSpec(entity="stock_position", schema_prefix=INVENTORY_KIND, statuses=INVENTORY_STATUSES, terminal=TERMINAL_INVENTORY_STATUSES, events=INVENTORY_EVENTS, table=_INVENTORY_TABLE, opening_event="count", reason_events=("recount", "write_down", "discontinue"), apply=_apply_inventory, ledger_model=InventoryLedger, receipt_model=InventoryReceipt, effect_boundary_model=InventoryEffectBoundary, plan_model=InventoryChainPlan, max_transitions=MAX_INVENTORY_TRANSITIONS)
StockPositionState = INVENTORY_LIFECYCLE.State


def open_stock_position(plan: InventoryChainPlan | Mapping[str, Any], scope: Mapping[str, Any], *, receipt: Mapping[str, Any], opened_at: str, actor_ref: str) -> Any:
    return INVENTORY_LIFECYCLE.open(plan, scope, opened_at=opened_at, actor_ref=actor_ref, receipt=receipt)


def advance_stock_position(plan: InventoryChainPlan | Mapping[str, Any], state: Any, command: Any) -> Any:
    return INVENTORY_LIFECYCLE.advance(plan, state, command)


# --------------------------------------------------------------------------- #
# Receipts from the hops' sealed artifacts
# --------------------------------------------------------------------------- #


def _provenance(provenance: Mapping[str, Any] | Any, *, tools: frozenset[str], lanes: tuple[str, ...], code: str) -> dict[str, Any]:
    raw = dict(detached(provenance))
    _require(str(raw.get("source_tool", "")) in tools, code, f"expected a read from {sorted(tools)}, got {raw.get('source_tool')!r}")
    _require(str(raw.get("lane", "")) in lanes, code, f"a {raw.get('source_tool')} read arrives on {lanes}, not {raw.get('lane')!r}")
    for key in ("observation_ref", "provenance_digest", "output_digest", "completed_at"):
        _require(bool(raw.get(key)), code, f"the provenance lacks {key}")
    return raw


def _level_row(payload: Any, *, sku_ref: str, location_ref: str) -> dict[str, Any]:
    raw = detached(payload)
    rows = list(raw.get("levels") or raw.get("inventory_levels") or raw.get("counts") or raw.get("data") or []) if isinstance(raw, Mapping) else list(raw)
    for item in rows:
        row = dict(item)
        if str(row.get("sku_ref") or row.get("sku") or "") == sku_ref and str(row.get("location_ref") or row.get("location_id") or row.get("location") or "") == location_ref:
            return row
    raise InventoryChainError("SKU_NOT_IN_READ", f"{sku_ref} at {location_ref} is not in the inventory read")


def count_receipt(plan: InventoryChainPlan | Mapping[str, Any], provenance: Mapping[str, Any] | Any, payload: Any, *, sku_ref: str, location_ref: str) -> dict[str, Any]:
    """The opening (or recount) receipt from a host-lane inventory read: this SKU's row at this location."""

    parsed_plan = InventoryChainPlan.model_validate(detached(plan))
    _require(parsed_plan.policy(sku_ref, location_ref) is not None, "SKU_UNPOLICED", f"{sku_ref} at {location_ref} has no policy in this plan")
    prov = _provenance(provenance, tools=INVENTORY_TOOLS, lanes=("host_read", "governed_read"), code="COUNT_NOT_BOUND")
    _require(str(prov["output_digest"]) == stable_digest(detached(payload)), "COUNT_NOT_BOUND", "the provenance does not seal this exact inventory read")
    row = _level_row(payload, sku_ref=sku_ref, location_ref=location_ref)
    on_hand = row.get("available") if row.get("available") is not None else row.get("on_hand", row.get("quantity"))
    _require(on_hand is not None, "COUNT_INCOMPLETE", "the inventory row carries no available or on-hand quantity")
    return {"sku_ref": sku_ref, "location_ref": location_ref, "on_hand": str(_qty(on_hand, field_name="on_hand")), "count_provenance": prov, "count_digest": str(prov["output_digest"]), "counted_at": str(row.get("updated_at") or prov.get("window_end") or prov["completed_at"]), "evidence_refs": [f"count:{prov['observation_ref']}"]}


def supplier_order(plan: InventoryChainPlan | Mapping[str, Any], states: Sequence[Any], *, supplier_ref: str, now: str) -> dict[str, Any]:
    """One supplier's order across the positions it supplies: whole cartons, topped up to the plan's minimum for that supplier.

    A position with an order already open is sized as well, counting what is on the way; it takes
    its line with ``further_purchase_receipt`` and the ``order_again`` event.

    Pass every position the supplier supplies; the others are ignored.  A position at or below its
    reorder point orders what its policy derives.  When that comes to less than the supplier's
    minimum, cartons are added one at a time to the position furthest below its own order level,
    which can be one that was not ordering.  Each position then proposes with this document
    (``reorder_proposal(..., supplier_order=...)``, or ``further_purchase_receipt`` when it has an
    order open) and the guard holds it to its line.
    """

    parsed_plan = plan if isinstance(plan, InventoryChainPlan) else InventoryChainPlan.model_validate(detached(plan))
    stamp = timestamp(now, field_name="now")
    lines: list[dict[str, Any]] = []
    for state in states:
        # the helper only reads; each position's guard re-checks its line against its own replayed ledger
        bound = state if isinstance(state, INVENTORY_LIFECYCLE.State) else INVENTORY_LIFECYCLE.bind(parsed_plan, state)[1]
        _require(bound.plan_digest == parsed_plan.plan_digest, "ORDER_SCOPE_MISMATCH", f"{bound.scope.entity_ref} belongs to another plan")
        ledger = bound.ledger
        policy = parsed_plan.policy(str(ledger.sku_ref), str(ledger.location_ref))
        if policy is None or policy.supplier_ref != supplier_ref or bound.status not in ("counted", "purchase_committed", "received"):
            continue
        lines.append({"sku_ref": policy.sku_ref, "location_ref": policy.location_ref, "on_hand": str(ledger.on_hand), "inbound": str(ledger.inbound), "reorder_point": str(policy.reorder_point), "safety_stock": str(policy.safety_stock), "reorder_quantity": str(policy.reorder_quantity), **({"case_size": str(policy.case_size)} if policy.case_size is not None else {}), "unit_cost": str(policy.standard_unit_cost), "lead_time_days": policy.lead_time_days})
    lines.sort(key=lambda line: f"{line['sku_ref']}@{line['location_ref']}")
    minimum = parsed_plan.minimum_for(supplier_ref) or Decimal("0")
    try:
        sized = _sized(lines, minimum)
    except ValueError as exc:
        raise InventoryChainError("MINIMUM_OUT_OF_REACH", str(exc)) from exc
    _require(any(final > 0 for _base, final in sized), "NOTHING_TO_ORDER", f"no position supplied by {supplier_ref} is at or below its reorder point")
    for line, (base, final) in zip(lines, sized):
        line.update({"base_quantity": str(base), "quantity": str(final), "expected_receipt_at": add_days(stamp, int(line["lead_time_days"]))})
    raw = {"company_ref": parsed_plan.company_ref, "currency": parsed_plan.currency, "plan_digest": parsed_plan.plan_digest, "supplier_ref": supplier_ref, "as_of": stamp, "minimum_amount": str(_money(minimum)), "lines": lines, "base_amount": str(_money(sum((Decimal(line["base_quantity"]) * Decimal(line["unit_cost"]) for line in lines), Decimal("0")))), "amount": str(_money(sum((Decimal(line["quantity"]) * Decimal(line["unit_cost"]) for line in lines), Decimal("0"))))}
    return seal(SupplierOrder, raw, "order_digest").to_dict()


def reorder_proposal(plan: InventoryChainPlan | Mapping[str, Any], state: Any, *, now: str, supplier_order: Mapping[str, Any] | Any | None = None) -> dict[str, Any]:
    """The reorder the policy derives from the position; refused above the reorder point.

    With a sealed ``supplier_order`` the quantity is this position's line in it, which can be a
    top-up for a position above its reorder point.
    """

    parsed_plan, bound = INVENTORY_LIFECYCLE.bind(plan, state)
    policy = parsed_plan.policy(str(bound.ledger.sku_ref), str(bound.ledger.location_ref))
    assert policy is not None
    stamp = timestamp(now, field_name="now")
    if supplier_order is not None:
        order = supplier_order if isinstance(supplier_order, SupplierOrder) else SupplierOrder.model_validate(dict(detached(supplier_order)))
        line = order.line(policy.sku_ref, policy.location_ref)
        _require(line is not None and line.quantity > 0, "NOTHING_ORDERED", f"the supplier order buys none of {policy.key}")
        assert line is not None
        return {"proposed_quantity": str(line.quantity), "expected_receipt_at": line.expected_receipt_at, "supplier_order": order.to_dict(), "evidence_refs": [f"policy:{policy.key}", f"order:{order.order_digest[:16]}"]}
    _require(parsed_plan.minimum_for(policy.supplier_ref) is None, "MINIMUM_NOT_PROVEN", f"{policy.supplier_ref} has a minimum order; size the whole order with supplier_order")
    _require(bound.ledger.available <= policy.reorder_point, "ABOVE_REORDER_POINT", f"{bound.ledger.available} available is above the reorder point {policy.reorder_point}")
    quantity, expected = _proposal(parsed_plan, policy, bound.ledger.on_hand, bound.ledger.inbound, stamp)
    return {"proposed_quantity": str(quantity), "expected_receipt_at": expected, "evidence_refs": [f"policy:{policy.key}"]}


def purchase_receipt(*, po_ref: str, supplier_ref: str, quantity: Any, unit_price: Any, authorization: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """A purchase as the operator commits it; the guard holds it to the proposal, the supplier, and the plan's authority rule."""

    qty, price = _qty(quantity, field_name="quantity"), decimal_value(unit_price, field_name="unit_price")
    receipt: dict[str, Any] = {"po_ref": po_ref, "supplier_ref": supplier_ref, "quantity": str(qty), "unit_price": str(price), "amount": str(_money(qty * price)), "evidence_refs": [f"po:{po_ref}"]}
    if authorization is not None:
        from lightbulb.authority_matrix import authorization_evidence

        evidence = authorization_evidence(authorization)
        receipt["authorization_proof"] = evidence["authorization_proof"]
        receipt["evidence_refs"] = [*receipt["evidence_refs"], *evidence["evidence_refs"]]
    return receipt


def further_purchase_receipt(plan: InventoryChainPlan | Mapping[str, Any], state: Any, *, now: str, po_ref: str, unit_price: Any, supplier_order: Mapping[str, Any] | Any | None = None, authorization: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Another order for a position whose earlier order has not been closed: the ``order_again`` receipt.

    The quantity is derived exactly as a reorder is, counting everything already on the way: the
    position's line in a sealed ``supplier_order``, or the policy's own quantity when the position
    is at or below its reorder point.
    """

    parsed_plan, bound = INVENTORY_LIFECYCLE.bind(plan, state)
    _require(bound.status in ("purchase_committed", "received"), "NO_OPEN_PURCHASE", "the position has no open purchase; propose a reorder instead")
    proposal = reorder_proposal(parsed_plan, bound, now=now, supplier_order=supplier_order)
    receipt = purchase_receipt(po_ref=po_ref, supplier_ref=str(bound.ledger.supplier_ref), quantity=proposal["proposed_quantity"], unit_price=unit_price, authorization=authorization)
    receipt["expected_receipt_at"] = proposal["expected_receipt_at"]
    if "supplier_order" in proposal:
        receipt["supplier_order"] = proposal["supplier_order"]
    receipt["evidence_refs"] = [*receipt["evidence_refs"], *proposal["evidence_refs"]]
    return receipt


def goods_receipt(provenance: Mapping[str, Any] | Any, payload: Mapping[str, Any] | Any, *, po_ref: str) -> dict[str, Any]:
    """From a host-lane receiving read: the units that arrived against the order and when."""

    prov = _provenance(provenance, tools=RECEIVING_TOOLS, lanes=("host_read", "governed_read"), code="RECEIPT_NOT_BOUND")
    raw = dict(detached(payload))
    _require(str(prov["output_digest"]) == stable_digest(raw), "RECEIPT_NOT_BOUND", "the provenance does not seal this exact goods receipt")
    _require(str(raw.get("po_ref") or raw.get("purchase_order_ref") or "") == po_ref, "PURCHASE_MISMATCH", f"the goods receipt names {raw.get('po_ref')}, not {po_ref}")
    quantity = raw.get("received_quantity", raw.get("quantity"))
    received_at = raw.get("received_at") or raw.get("completed_at")
    _require(quantity is not None and received_at is not None, "RECEIPT_INCOMPLETE", "a goods receipt carries the units received and the time")
    return {"po_ref": po_ref, "received_quantity": str(_qty(quantity, field_name="received_quantity")), "received_at": timestamp(str(received_at), field_name="received_at"), "receiving_provenance": prov, "receiving_digest": str(prov["output_digest"]), "evidence_refs": [f"receipt:{prov['observation_ref']}"]}


def landed_cost_receipt(payable_state: Any, *, source_plan: Any, freight_amount: Any = "0", duty_amount: Any = "0", evidence_refs: Sequence[str] = (), po_ref: str | None = None) -> dict[str, Any]:
    """From the supplier's payable case: retained whole and replayed at the consuming transition.

    Name ``po_ref`` for a further purchase and apply the receipt with ``record_further_landed_cost``.
    """

    from lightbulb.payables_chain import PAYABLES_CHAIN_LIFECYCLE

    try:
        plan, state = PAYABLES_CHAIN_LIFECYCLE.bind(source_plan, payable_state)
    except (ValueError, TypeError, KeyError) as exc:
        raise InventoryChainError("BILL_NOT_PROVEN", "retain the original payable state and its sealed plan") from exc
    _require(state.status in COSTABLE_PAYABLE_STATUSES, "BILL_NOT_APPROVED", f"the payable case is {state.status}")
    return {"payable_source": state.to_dict(), "payable_plan": plan.to_dict(), "freight_amount": str(_money(decimal_value(freight_amount, field_name="freight_amount"))), "duty_amount": str(_money(decimal_value(duty_amount, field_name="duty_amount"))), "evidence_refs": [f"payable:{state.scope.entity_ref}:{state.state_digest[:16]}", *evidence_refs], **({"po_ref": po_ref} if po_ref is not None else {})}


def cogs_receipt(batch_state: Any, *, source_plan: Any, sku_ref: str) -> dict[str, Any]:
    """From a settled storefront batch: this SKU's units from the batch's own lines."""

    from lightbulb.storefront_settlement_chain import STOREFRONT_SETTLEMENT_LIFECYCLE

    try:
        plan, state = STOREFRONT_SETTLEMENT_LIFECYCLE.bind(source_plan, batch_state)
    except (ValueError, TypeError, KeyError) as exc:
        raise InventoryChainError("BATCH_NOT_PROVEN", "retain the original settlement batch and its sealed plan") from exc
    _require(state.status in SETTLED_BATCH_STATUSES, "BATCH_NOT_SETTLED", f"the batch is {state.status}")
    line = next((item for item in state.ledger.sku_lines if str(item.sku_ref) == sku_ref), None)
    _require(line is not None, "SKU_NOT_IN_BATCH", f"{sku_ref} sold no units in {state.scope.entity_ref}")
    assert line is not None
    return {"settlement_source": state.to_dict(), "settlement_plan": plan.to_dict(), "units_sold": str(Decimal(line.units).quantize(_QTY)), "batch_ref": state.scope.entity_ref, "evidence_refs": [f"batch:{state.scope.entity_ref}:{state.state_digest[:16]}"]}


def write_down_receipt(*, amount: Any, units: Any = "0", evidence_refs: Sequence[str] = ()) -> dict[str, Any]:
    return {"write_down_amount": str(_money(decimal_value(amount, field_name="amount"))), "write_down_units": str(_qty(units, field_name="units")), "evidence_refs": list(evidence_refs)}


# --------------------------------------------------------------------------- #
# What the chain hands to the other engines
# --------------------------------------------------------------------------- #


def expected_bill(state: Any, *, source_plan: Any, po_ref: str | None = None) -> dict[str, Any]:
    """What the supplier's bill for the open purchase must say before it costs stock: the three-way match, stated up front.

    ``po_ref`` picks one of the position's further purchases; without it the bill is for the position's own purchase.
    """

    plan, bound = INVENTORY_LIFECYCLE.bind(source_plan, state)
    ledger = bound.ledger
    if po_ref is not None and po_ref != ledger.po_ref:
        record = ledger.further(po_ref)
        _require(record is not None, "NO_OPEN_PURCHASE", f"{po_ref} is not an open purchase of this position")
        assert record is not None
        got = record.status == "received"
        units = record.received_quantity if got else record.quantity
        return {"schema": EXPECTED_BILL_SCHEMA, "po_ref": record.po_ref, "supplier_ref": ledger.supplier_ref, "currency": plan.currency, "units": str(units), "unit_price": str(record.unit_price), "amount": str(_money(units * record.unit_price)), "basis": "received units at the committed unit price" if got else "committed units at the committed unit price; the received quantity governs once goods arrive", "position_digest": bound.state_digest}
    _require(ledger.po_ref is not None, "NO_OPEN_PURCHASE", "the position has no open purchase")
    units = ledger.received_quantity if ledger.received_quantity > 0 else ledger.committed_quantity
    return {"schema": EXPECTED_BILL_SCHEMA, "po_ref": ledger.po_ref, "supplier_ref": ledger.supplier_ref, "currency": plan.currency, "units": str(units), "unit_price": str(ledger.committed_unit_price), "amount": str(_money(units * ledger.committed_unit_price)), "basis": "received units at the committed unit price" if ledger.received_quantity > 0 else "committed units at the committed unit price; the received quantity governs once goods arrive", "position_digest": bound.state_digest}


def inventory_cogs_receipt(state: Any, *, source_plan: Any, centre_ref: str, engine: str | None = None, category: str | None = None) -> dict[str, Any]:
    """The cost register's source receipt for the last batch this position costed: replayed, keyed by SKU and batch, never typed.

    The centre, and the engine or overhead category it carries, are the operator's
    attribution choice; the amount, the time, and the identity come from the replayed position.
    """

    plan, bound = INVENTORY_LIFECYCLE.bind(source_plan, state)
    ledger = bound.ledger
    _require(ledger.last_cogs_batch_ref is not None and ledger.last_cogs_at is not None, "NO_COGS_RECOGNISED", "the position has costed no batch")
    return {"source_kind": "inventory_cogs", "source_ref": f"inventory_cogs:{ledger.sku_ref}:{ledger.location_ref}:{ledger.last_cogs_batch_ref}", "source_digest": bound.state_digest, "centre_ref": centre_ref, "amount": str(ledger.last_cogs_amount), "currency": plan.currency, "occurred_at": ledger.last_cogs_at, "engine": engine, "category": category, "operator_supplied": engine is not None or category is not None, "source_state": bound.to_dict(), "source_plan": plan.to_dict(), "evidence_refs": [f"stock_position:{bound.scope.entity_ref}:{bound.state_digest[:16]}"]}


def stockout_risk_signal(state: Any, *, source_plan: Any, emitted_at: str) -> dict[str, Any] | None:
    """A ``signals.stockout_risk`` payload when the position is at or below its reorder point with nothing inbound; ``None`` otherwise."""

    plan, bound = INVENTORY_LIFECYCLE.bind(source_plan, state)
    ledger = bound.ledger
    policy = plan.policy(str(ledger.sku_ref), str(ledger.location_ref))
    assert policy is not None
    if bound.status in TERMINAL_INVENTORY_STATUSES or ledger.available > policy.reorder_point or ledger.inbound > 0:
        return None
    return {"name": "signals.stockout_risk", "producer": INVENTORY_KIND, "emitted_at": timestamp(emitted_at, field_name="emitted_at"), "payload": {"sku_ref": str(ledger.sku_ref), "location_ref": str(ledger.location_ref), "on_hand": str(ledger.on_hand), "reorder_point": str(policy.reorder_point), "source_digest": bound.state_digest}}


def _rows(payload: Any, *names: str) -> list[dict[str, Any]]:
    raw = detached(payload)
    if isinstance(raw, Mapping):
        return [dict(item) for item in next((raw[name] for name in (*names, "data") if raw.get(name)), [])]
    return [dict(item) for item in raw]


def _stamp_of(value: Any, *, field_name: str) -> str:
    """A host date is a day or an instant; a day means its first instant in UTC."""

    text = str(value)
    return timestamp(text if "T" in text else f"{text}T00:00:00Z", field_name=field_name)


def _row_matches(row: Mapping[str, Any], *, sku_ref: str, location_ref: str) -> bool:
    location = row.get("location_ref") or row.get("location_id") or row.get("location")
    return str(row.get("sku_ref") or row.get("sku") or "") == sku_ref and (location is None or str(location) == location_ref)


def _invoiced_sales(plan: InventoryChainPlan, prov: Mapping[str, Any], rows: Sequence[Mapping[str, Any]], *, sku_ref: str, location_ref: str, batch_ref: str, window_start: str, window_end: str) -> dict[str, Any]:
    start, end = timestamp(window_start, field_name="window_start"), timestamp(window_end, field_name="window_end")
    by_stamp: dict[str, list[Any]] = {}
    credit_lines, credited = 0, Decimal("0")
    for row in rows:
        if not _row_matches(row, sku_ref=sku_ref, location_ref=location_ref):
            continue
        when = row.get("invoiced_at") or row.get("invoice_date") or row.get("date")
        units = row.get("units", row.get("quantity"))
        _require(when is not None and units is not None, "SALES_INCOMPLETE", "an invoice line carries its date and its units")
        stamp = _stamp_of(when, field_name="invoiced_at")
        if not (parsed(start) <= parsed(stamp) < parsed(end)):
            continue
        quantity = _dec(units, field_name="units", quantum=_QTY, allow_negative=True)
        if quantity <= 0:
            credit_lines, credited = credit_lines + 1, credited - quantity
            continue
        amount = row.get("net_amount", row.get("amount"))
        _require(amount is not None, "SALES_INCOMPLETE", "an invoice line carries its net amount")
        bucket = by_stamp.setdefault(stamp, [Decimal("0"), Decimal("0"), 0])
        bucket[0] += quantity
        bucket[1] += decimal_value(amount, field_name="net_amount")
        bucket[2] += 1
    _require(bool(by_stamp), "NO_SALES_IN_WINDOW", f"{sku_ref} at {location_ref} was not invoiced between {start} and {end}")
    lines = [{"invoiced_at": stamp, "units": str(by_stamp[stamp][0].quantize(_QTY)), "net_amount": str(_money(by_stamp[stamp][1])), "invoices": by_stamp[stamp][2]} for stamp in sorted(by_stamp, key=parsed)]
    _require(len(lines) <= MAX_INVOICED_SALE_LINES, "SALES_WINDOW_TOO_LONG", f"one document seals at most {MAX_INVOICED_SALE_LINES} dated lines; cut the window")
    raw = {"company_ref": plan.company_ref, "currency": plan.currency, "sku_ref": sku_ref, "location_ref": location_ref, "batch_ref": batch_ref, "window_start": start, "window_end": end, "lines": lines, "units": str(sum((Decimal(line["units"]) for line in lines), Decimal("0")).quantize(_QTY)), "net_amount": str(_money(sum((Decimal(line["net_amount"]) for line in lines), Decimal("0")))), "credit_lines": credit_lines, "credited_units": str(credited.quantize(_QTY)), "provenance": dict(prov), "read_digest": str(prov["output_digest"])}
    return seal(InvoicedSales, raw, "sales_digest").to_dict()


def invoiced_sales(plan: InventoryChainPlan | Mapping[str, Any], provenance: Mapping[str, Any] | Any, payload: Any, *, sku_ref: str, location_ref: str, batch_ref: str, window_start: str, window_end: str) -> dict[str, Any]:
    """One SKU's invoiced sales inside the window, sealed from a host-lane read of the invoice lines.

    Lines that share an instant are summed; credit lines (zero or negative units) are counted on the
    document and never reduce the sale: returned stock comes back through ``restock`` or a recount.
    """

    parsed_plan = plan if isinstance(plan, InventoryChainPlan) else InventoryChainPlan.model_validate(detached(plan))
    _require(parsed_plan.policy(sku_ref, location_ref) is not None, "SKU_UNPOLICED", f"{sku_ref} at {location_ref} has no policy in this plan")
    prov = _provenance(provenance, tools=INVOICE_TOOLS, lanes=("host_read", "governed_read"), code="SALES_NOT_BOUND")
    _require(str(prov["output_digest"]) == stable_digest(detached(payload)), "SALES_NOT_BOUND", "the provenance does not seal this exact invoice read")
    return _invoiced_sales(parsed_plan, prov, _rows(payload, "lines", "invoice_lines"), sku_ref=sku_ref, location_ref=location_ref, batch_ref=batch_ref, window_start=window_start, window_end=window_end)


def invoiced_sale_receipt(sales: Mapping[str, Any] | Any) -> dict[str, Any]:
    """The receipt that costs a sealed ``InvoicedSales`` document against its position."""

    doc = sales if isinstance(sales, InvoicedSales) else InvoicedSales.model_validate(dict(detached(sales)))
    return {"invoiced_sales": doc.to_dict(), "units_sold": str(doc.units), "batch_ref": doc.batch_ref, "evidence_refs": [f"invoices:{doc.provenance['observation_ref']}"]}


def _past_purchase(prov: Mapping[str, Any], row: Mapping[str, Any], *, po_ref: str) -> dict[str, Any]:
    quantity, received = row.get("quantity", row.get("ordered_quantity")), row.get("received_quantity")
    ordered_at, received_at = row.get("ordered_at") or row.get("order_date"), row.get("received_at") or row.get("received_date")
    price, supplier = row.get("unit_price", row.get("unit_cost")), row.get("supplier_ref") or row.get("supplier")
    _require(None not in (quantity, received, ordered_at, received_at, price, supplier), "PAST_PURCHASE_INCOMPLETE", f"{po_ref} needs the supplier, the quantity ordered, the unit price, the order date, the units received, and the receipt date")
    qty, unit_price = _qty(quantity, field_name="quantity"), decimal_value(price, field_name="unit_price")
    receipt: dict[str, Any] = {"po_ref": po_ref, "supplier_ref": str(supplier), "quantity": str(qty), "unit_price": str(unit_price), "amount": str(_money(qty * unit_price)), "ordered_at": _stamp_of(ordered_at, field_name="ordered_at"), "received_quantity": str(_qty(received, field_name="received_quantity")), "received_at": _stamp_of(received_at, field_name="received_at"), "receiving_provenance": dict(prov), "receiving_digest": str(prov["output_digest"]), "evidence_refs": [f"po:{po_ref}", f"history:{prov['observation_ref']}"]}
    expected = row.get("expected_receipt_at") or row.get("expected_date") or row.get("due_date")
    if expected is not None:
        receipt["expected_receipt_at"] = _stamp_of(expected, field_name="expected_receipt_at")
    if row.get("receipt_ref") is not None:
        receipt["receipt_ref"] = str(row["receipt_ref"])
    return receipt


def past_purchase_receipt(plan: InventoryChainPlan | Mapping[str, Any], provenance: Mapping[str, Any] | Any, payload: Any, *, po_ref: str, sku_ref: str, location_ref: str, receipt_ref: str | None = None) -> dict[str, Any]:
    """One delivery of a purchase order placed before the position was governed here, from a host-lane read of the purchase history.

    The row is a recorded fact: the quantity is what was ordered, not what the policy would propose,
    and the expected date is the supplier's own quote when the read carries one.
    """

    parsed_plan = plan if isinstance(plan, InventoryChainPlan) else InventoryChainPlan.model_validate(detached(plan))
    _require(parsed_plan.policy(sku_ref, location_ref) is not None, "SKU_UNPOLICED", f"{sku_ref} at {location_ref} has no policy in this plan")
    prov = _provenance(provenance, tools=PURCHASE_HISTORY_TOOLS, lanes=("host_read", "governed_read"), code="PAST_PURCHASE_NOT_BOUND")
    _require(str(prov["output_digest"]) == stable_digest(detached(payload)), "PAST_PURCHASE_NOT_BOUND", "the provenance does not seal this exact purchase history read")
    matches = [row for row in _rows(payload, "purchases", "purchase_orders", "receipts") if str(row.get("po_ref") or row.get("purchase_order_ref") or "") == po_ref and _row_matches(row, sku_ref=sku_ref, location_ref=location_ref) and (receipt_ref is None or str(row.get("receipt_ref") or "") == receipt_ref)]
    _require(len(matches) == 1, "PAST_PURCHASE_AMBIGUOUS" if matches else "PAST_PURCHASE_UNKNOWN", f"{len(matches)} row(s) in the read are {po_ref} for {sku_ref} at {location_ref}" + ("; name the receipt_ref" if matches else ""))
    return _past_purchase(prov, matches[0], po_ref=po_ref)


def _open_purchase(prov: Mapping[str, Any], row: Mapping[str, Any], *, po_ref: str, lead_time_days: int) -> dict[str, Any]:
    quantity, ordered_at = row.get("quantity", row.get("ordered_quantity")), row.get("ordered_at") or row.get("order_date")
    price, supplier = row.get("unit_price", row.get("unit_cost")), row.get("supplier_ref") or row.get("supplier")
    _require(None not in (quantity, ordered_at, price, supplier), "OPEN_PURCHASE_INCOMPLETE", f"{po_ref} needs the supplier, the quantity ordered, the unit price, and the order date")
    outstanding = _qty(quantity, field_name="quantity") - _qty(row.get("received_quantity") or 0, field_name="received_quantity")
    _require(outstanding > 0, "PURCHASE_NOT_OPEN", f"{po_ref} has nothing still to come; record it with past_purchase_receipt")
    unit_price, placed = decimal_value(price, field_name="unit_price"), _stamp_of(ordered_at, field_name="ordered_at")
    expected = row.get("expected_receipt_at") or row.get("expected_date") or row.get("due_date")
    return {"po_ref": po_ref, "supplier_ref": str(supplier), "quantity": str(outstanding), "unit_price": str(unit_price), "amount": str(_money(outstanding * unit_price)), "ordered_at": placed, "expected_receipt_at": _stamp_of(expected, field_name="expected_receipt_at") if expected is not None else add_days(placed, lead_time_days), "receiving_provenance": dict(prov), "receiving_digest": str(prov["output_digest"]), "evidence_refs": [f"po:{po_ref}", f"history:{prov['observation_ref']}"]}


def open_purchase_receipt(plan: InventoryChainPlan | Mapping[str, Any], provenance: Mapping[str, Any] | Any, payload: Any, *, po_ref: str, sku_ref: str, location_ref: str) -> dict[str, Any]:
    """A purchase order already placed and still to arrive, from a host-lane read of the purchase history.

    The position adopts it as its open purchase: the quantity is what is still to come and the
    expected date is the supplier's own, or the order date plus the policy's lead time when the
    read carries none.  From there the goods are received and the bill is matched as for any order.
    """

    parsed_plan = plan if isinstance(plan, InventoryChainPlan) else InventoryChainPlan.model_validate(detached(plan))
    policy = parsed_plan.policy(sku_ref, location_ref)
    _require(policy is not None, "SKU_UNPOLICED", f"{sku_ref} at {location_ref} has no policy in this plan")
    assert policy is not None
    prov = _provenance(provenance, tools=PURCHASE_HISTORY_TOOLS, lanes=("host_read", "governed_read"), code="OPEN_PURCHASE_NOT_BOUND")
    _require(str(prov["output_digest"]) == stable_digest(detached(payload)), "OPEN_PURCHASE_NOT_BOUND", "the provenance does not seal this exact purchase read")
    matches = [row for row in _rows(payload, "purchases", "purchase_orders", "receipts") if str(row.get("po_ref") or row.get("purchase_order_ref") or "") == po_ref and _row_matches(row, sku_ref=sku_ref, location_ref=location_ref)]
    _require(len(matches) == 1, "OPEN_PURCHASE_AMBIGUOUS" if matches else "OPEN_PURCHASE_UNKNOWN", f"{len(matches)} row(s) in the read are {po_ref} for {sku_ref} at {location_ref}")
    return _open_purchase(prov, matches[0], po_ref=po_ref, lead_time_days=policy.lead_time_days)


STOCK_ISSUE_SCHEMA = "lightbulb.inventory_stock_issue.v1"


def issue_receipt(*, units: Any, issue_ref: str, purpose: str, issued_at: str) -> dict[str, Any]:
    """Stock drawn from the position for a job, a sample, or internal use, at the position's weighted average cost."""

    return {"issue_units": str(Decimal(str(units)).quantize(_QTY)), "issue_ref": issue_ref, "issue_purpose": purpose, "issued_at": timestamp(issued_at, field_name="issued_at"), "evidence_refs": [f"issue:{issue_ref}"]}


def stock_issue(state: Any, *, source_plan: Any, issue_ref: str) -> dict[str, Any]:
    """What the work order chain binds: one issue from the replayed position, valued at the cost the position carried."""

    plan, bound = INVENTORY_LIFECYCLE.bind(source_plan, state)
    record = next((item for item in bound.ledger.issues if item.issue_ref == issue_ref), None)
    _require(record is not None, "ISSUE_UNKNOWN", f"{issue_ref} drew no stock from this position")
    assert record is not None
    return {"schema": STOCK_ISSUE_SCHEMA, "sku_ref": bound.ledger.sku_ref, "location_ref": bound.ledger.location_ref, "issue_ref": record.issue_ref, "purpose": record.purpose, "units": str(record.units), "unit_cost": str(record.unit_cost), "value": str(record.value), "currency": plan.currency, "issued_at": record.issued_at, "position_ref": bound.scope.entity_ref, "source_digest": bound.state_digest}


def inventory_summary(states: Sequence[Any], *, now: str) -> dict[str, Any]:
    """Stock value, positions below their reorder point, dead stock, and the money the chain has proven."""

    stamp = timestamp(now, field_name="now")
    open_states = [state for state in states if state.status not in TERMINAL_INVENTORY_STATUSES]
    value = sum((state.ledger.stock_value for state in open_states), Decimal("0"))
    below = [state.scope.entity_ref for state in open_states if state.ledger.available <= state.ledger.reorder_point]
    dead = [state.scope.entity_ref for state in open_states if state.ledger.on_hand > 0 and (state.ledger.last_sale_at is None or (parsed(stamp) - parsed(state.ledger.last_sale_at)).days > 90)]
    counts = {status: sum(1 for state in states if state.status == status) for status in INVENTORY_STATUSES}
    return {"positions": len(states), "by_status": counts, "stock_value": str(_money(value)), "inbound_value": str(_money(sum((state.ledger.committed_amount for state in open_states), Decimal("0")) + sum((item.amount for state in open_states for item in state.ledger.further_purchases if item.status == "on_order"), Decimal("0")))), "below_reorder_point": below, "dead_stock": dead, "cogs_recognised": str(_money(sum((state.ledger.cogs_total for state in states), Decimal("0")))), "units_sold": str(sum((state.ledger.units_sold_total for state in states), Decimal("0")).quantize(_QTY)), "shrinkage_value": str(_money(sum((state.ledger.shrinkage_value for state in states), Decimal("0")))), "write_downs": str(_money(sum((state.ledger.write_down_total for state in states), Decimal("0"))))}


INVENTORY_MANIFEST: dict[str, Any] = {
    "schema": "lightbulb.company_engine_manifest.v1",
    "engine": INVENTORY_KIND,
    "golden_loop": INVENTORY_GOLDEN_LOOP,
    "stages": ["count", "propose_reorder", "commit_purchase", "receive", "record_landed_cost", "recognise_cogs", "restock", "issue", "invoice_sale", "record_past_purchase", "adopt_open_purchase", "order_again", "receive_further", "record_further_landed_cost"],
    "statuses": list(INVENTORY_STATUSES),
    "events": list(INVENTORY_EVENTS),
    "hops": {"count": "host-lane inventory read at the policy's standard cost", "propose_reorder": "policy-derived quantity and expected receipt", "commit_purchase": "operator purchase at the proposal, optionally under commitment authority", "receive": "host-lane goods receipt against the open purchase", "record_landed_cost": "the supplier's replayed payable case equal to received units at the committed price, plus freight and duty", "recognise_cogs": "a settled storefront batch's own SKU line at the weighted average cost", "restock": "resaleable units from a returned order in the fulfilment chain, fenced by its state digest", "issue": "stock drawn for a job, a sample, or internal use at the position's weighted average cost, once per issue", "invoice_sale": "one SKU's dated invoice lines from a host-lane accounting read, sealed per window, at the weighted average cost", "record_past_purchase": "one delivery of an order placed before the position was governed here, as the host's purchase history recorded it", "adopt_open_purchase": "an order already placed and still to arrive becomes the position's open purchase, from the host's purchase history", "order_again": "a further purchase while an earlier one is open, at the policy-derived quantity counting everything on the way", "receive_further": "host-lane goods receipt against one further purchase, by its order ref", "record_further_landed_cost": "the supplier's replayed payable case for one further purchase, equal to its received units at its price"},
    "required_connectors": ["shopify", "stripe", "quickbooks", "lightbulb.sdk_engine_state"],
    "hard_rules": [
        "a reorder is derived from the policy and the position; the caller cannot type a quantity",
        "a bill costs stock only when it equals the received units at the committed price; anything else is reconciled by a human",
        "units sold come from the settled batch's own SKU line and each batch costs a position once",
        "selling more than is held or a recount beyond tolerance stops the position for reconciliation",
        "the cost register receives COGS as a replayed source keyed by SKU and batch",
        "invoiced sales windows never overlap and never reach back before the last count, so an invoice line costs a position once",
        "a past purchase is a recorded fact that adds stock once per receipt; it never opens, changes, or closes the position's own purchase cycle",
        "a reconstructed opening level is marked on the ledger and can never be applied as a recount",
        "a policy with a case size orders whole cartons; a supplier with a minimum is ordered from only through a sealed supplier order that reaches it",
        "an adopted open purchase carries the host's own quantity, price, and dates and is received and billed like any other",
        "a position can hold further open purchases beside its own; each is derived, received, and billed on its own order ref, and everything on the way counts before more is ordered",
    ],
}

__all__ = ["FurtherPurchase", "MAX_FURTHER_PURCHASES", "further_purchase_receipt", "COSTABLE_PAYABLE_STATUSES", "EXPECTED_BILL_SCHEMA", "INVOICED_SALES_SCHEMA", "INVOICE_TOOLS", "PURCHASE_HISTORY_TOOLS", "STOCK_RECONSTRUCTION_TOOL", "InvoicedSaleLine", "InvoicedSales", "invoiced_sale_receipt", "invoiced_sales", "past_purchase_receipt", "SUPPLIER_ORDER_SCHEMA", "SupplierMinimum", "SupplierOrder", "SupplierOrderLine", "open_purchase_receipt", "supplier_order", "INVENTORY_EVENTS", "INVENTORY_GOLDEN_LOOP", "INVENTORY_KIND", "INVENTORY_LIFECYCLE", "INVENTORY_MANIFEST", "INVENTORY_STATUSES", "INVENTORY_TOOLS", "RECEIVING_TOOLS", "SETTLED_BATCH_STATUSES", "TERMINAL_INVENTORY_STATUSES", "InventoryChainError", "InventoryChainPlan", "InventoryLedger", "InventoryReceipt", "SkuPolicy", "StockPositionState", "advance_stock_position", "cogs_receipt", "compile_inventory_chain", "count_receipt", "expected_bill", "goods_receipt", "inventory_cogs_receipt", "inventory_summary", "landed_cost_receipt", "open_stock_position", "purchase_receipt", "reorder_proposal", "stockout_risk_signal", "write_down_receipt"]

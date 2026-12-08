
"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { supabase } from "../lib/supabase";
import CopyButton from "../components/CopyButton";

type ShippingAddress = {
  line1?: string;
  line2?: string | null;
  city?: string;
  state?: string;
  postal_code?: string;
  country?: string;
};

type OrderItem = {
  id: number;
  product_name: string;
  price: number;
  quantity: number;
};

type Order = {
  id: number;
  subtotal: number | null;
  tax: number | null;
  total: number;
  status: string;
  created_at: string;
  user_id: string;
  customer_name: string | null;
  customer_email: string | null;
  customer_phone: string | null;
  shipping_address: ShippingAddress | null;
  order_items: OrderItem[];
};

const STATUS_OPTIONS = [
  "pending_payment",
  "paid",
  "processing",
  "shipped",
  "delivered",
];

function formatStatus(status: string) {
  switch (status) {
    case "pending_payment":
      return "Pending Payment";
    case "paid":
      return "Paid";
    case "processing":
      return "Processing";
    case "shipped":
      return "Shipped";
    case "delivered":
      return "Delivered";
    default:
      return status;
  }
}

function getNextStatuses(status: string): string[] {
  switch (status) {
    case "pending_payment":
      return ["paid"];
    case "paid":
      return ["processing", "shipped"];
    case "processing":
      return ["shipped"];
    case "shipped":
      return ["delivered"];
    default:
      return [];
  }
}

function formatAddress(address: ShippingAddress | null) {
  if (!address) return "No shipping address saved.";

  return [
    address.line1,
    address.line2,
    `${address.city ?? ""}, ${address.state ?? ""} ${
      address.postal_code ?? ""
    }`.trim(),
    address.country,
  ]
    .filter(Boolean)
    .join("\n");
}

function getStatusStyles(status: string) {
  switch (status) {
    case "pending_payment":
      return "bg-yellow-100 text-yellow-800";
    case "paid":
      return "bg-green-100 text-green-700";
    case "processing":
      return "bg-blue-100 text-blue-700";
    case "shipped":
      return "bg-orange-100 text-orange-700";
    case "delivered":
      return "bg-green-100 text-green-700";
    default:
      return "bg-gray-100 text-gray-700";
  }
}

function escapeCsv(value: string | number | null | undefined) {
  let stringValue = String(value ?? "");

  // Prevent spreadsheet formula injection.
  if (/^[\s]*[=+\-@]/.test(stringValue) ||
      /^[\t\r\n]/.test(stringValue)) {
    stringValue = "'" + stringValue;
  }

  return `"${stringValue.replace(/"/g, '""')}"`;
}

function downloadOrdersCsv(orders: Order[]) {
  const headers = [
    "Order ID",
    "Date",
    "Status",
    "Subtotal",
    "Tax",
    "Total",
    "Customer Name",
    "Customer Email",
    "Customer Phone",
    "Shipping Address",
    "Items",
  ];

  const rows = orders.map((order) => {
    const items = order.order_items
      ?.map(
        (item) =>
          `${item.product_name} x${item.quantity} @ $${Number(
            item.price
          ).toFixed(2)}`
      )
      .join("; ");

    return [
      order.id,
      new Date(order.created_at).toLocaleString(),
      order.status,
      Number(order.subtotal ?? 0).toFixed(2),
      Number(order.tax ?? 0).toFixed(2),
      Number(order.total).toFixed(2),
      order.customer_name,
      order.customer_email,
      order.customer_phone,
      formatAddress(order.shipping_address).replace(/\n/g, ", "),
      items,
    ];
  });

  const csv = [
    headers.map(escapeCsv).join(","),
    ...rows.map((row) => row.map(escapeCsv).join(",")),
  ].join("\n");

  const blob = new Blob([csv], {
    type: "text/csv;charset=utf-8;",
  });

  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");
  link.href = url;
  link.download = `orders-${new Date()
    .toISOString()
    .slice(0, 10)}.csv`;

  link.click();

  URL.revokeObjectURL(url);
}

export default function AdminPage() {
  const [orders, setOrders] = useState<Order[]>([]);
  const [message, setMessage] = useState("Loading...");
  const [isAdmin, setIsAdmin] = useState<boolean | null>(null);
  const [statusFilter, setStatusFilter] = useState("all");
  const [updatingOrderId, setUpdatingOrderId] =
    useState<number | null>(null);

  useEffect(() => {
    async function loadPage() {
      const {
        data: { user },
        error: userError,
      } = await supabase.auth.getUser();

      if (userError || !user) {
        setIsAdmin(false);
        setMessage("Please log in first.");
        return;
      }

      const { data: profile } = await supabase
        .from("profiles")
        .select("is_admin")
        .eq("id", user.id)
        .single();

      if (!profile?.is_admin) {
        setIsAdmin(false);
        setMessage("You do not have access to this page.");
        return;
      }

      setIsAdmin(true);

      const { data, error } = await supabase
        .from("orders")
        .select(`
          id,
          subtotal,
          tax,
          total,
          status,
          created_at,
          user_id,
          customer_name,
          customer_email,
          customer_phone,
          shipping_address,
          order_items (
            id,
            product_name,
            price,
            quantity
          )
        `)
        .order("created_at", { ascending: false });

      if (error) {
        setMessage(error.message);
        return;
      }

      setOrders((data as Order[]) || []);

      setMessage(
        data && data.length === 0
          ? "No orders found."
          : ""
      );
    }

    loadPage();
  }, []);

  async function handleStatusChange(
    orderId: number,
    newStatus: string
  ) {
    if (!isAdmin || updatingOrderId !== null) return;

    const order = orders.find((o) => o.id === orderId);

    if (!order || order.status === newStatus) return;

    if (!getNextStatuses(order.status).includes(newStatus)) {
      setMessage("Invalid order status change.");
      return;
    }

    if (
      order.status === "pending_payment" &&
      newStatus === "paid"
    ) {
      const confirmed = window.confirm(
        `Confirm payment for Order #${orderId}?\n\n` +
        `Order total: $${Number(order.total).toFixed(2)} CAD\n\n` +
        "Only confirm if you have verified that the full payment " +
        "has been deposited into your business bank account."
      );

      if (!confirmed) return;
    }

    setUpdatingOrderId(orderId);
    setMessage("");

    try {
      const { data, error } = await supabase
        .from("orders")
        .update({ status: newStatus })
        .eq("id", orderId)
        .eq("status", order.status)
        .select("id, status")
        .single();

      if (error || !data) {
        console.error("Status update failed:", error);

        setMessage(
          "Unable to update order status. Refresh the page and try again."
        );

        return;
      }

      setOrders((prev) =>
        prev.map((order) =>
          order.id === orderId
            ? { ...order, status: data.status }
            : order
        )
      );
    } catch (error) {
      console.error("Status update error:", error);
      setMessage("Unable to update order status.");
    } finally {
      setUpdatingOrderId(null);
    }
  }

  if (isAdmin === null || isAdmin === false) {
    return <p className="p-6">{message}</p>;
  }

  const filteredOrders =
    statusFilter === "all"
      ? orders
      : orders.filter((o) => o.status === statusFilter);

  return (
    <main className="mx-auto max-w-6xl px-6 py-10">
      <h1 className="text-3xl font-bold">Admin Orders</h1>

      <Link
        href="/admin/products"
        className="mt-4 inline-block rounded-full border px-4 py-2 text-sm hover:bg-gray-50"
      >
        Manage Products
      </Link>

      {message && (
        <p
          role="status"
          className="mt-4 rounded-lg border bg-gray-50 p-3 text-sm"
        >
          {message}
        </p>
      )}

      <div className="mt-4 flex flex-wrap gap-3">
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-lg border px-3 py-2"
        >
          <option value="all">All Orders</option>

          {STATUS_OPTIONS.map((s) => (
            <option key={s} value={s}>
              {formatStatus(s)}
            </option>
          ))}
        </select>

        <button
          onClick={() => downloadOrdersCsv(filteredOrders)}
          className="rounded-lg border px-4 py-2"
        >
          Export CSV
        </button>
      </div>

      <p className="mt-3 text-sm text-gray-500">
        Showing {filteredOrders.length} order(s)
      </p>

      <div className="mt-6 space-y-6">
        {filteredOrders.map((order) => {
          const address = formatAddress(order.shipping_address);

          return (
            <div
              key={order.id}
              className="rounded-xl border p-6"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-lg font-semibold">
                  Order #{order.id}
                </h2>

                <span
                  className={`rounded-full px-3 py-1 text-sm font-medium ${getStatusStyles(
                    order.status
                  )}`}
                >
                  {formatStatus(order.status)}
                </span>
              </div>

              <p className="mt-1 text-xs text-gray-500">
                {new Date(order.created_at).toLocaleString()}
              </p>

              <div className="mt-4 space-y-1">
                <p className="text-sm text-gray-600">
                  Subtotal: $
                  {Number(order.subtotal ?? 0).toFixed(2)} CAD
                </p>

                <p className="text-sm text-gray-600">
                  Tax: $
                  {Number(order.tax ?? 0).toFixed(2)} CAD
                </p>

                <p className="text-lg font-bold">
                  Total: $
                  {Number(order.total).toFixed(2)} CAD
                </p>
              </div>

              {order.status === "pending_payment" && (
                <div className="mt-4 rounded-lg border border-yellow-200 bg-yellow-50 p-3 text-sm text-yellow-800">
                  Awaiting payment. Verify the deposit in your
                  business bank account before marking this
                  order as paid.
                </div>
              )}

              <div className="mt-4">
                <label
                  htmlFor={`status-${order.id}`}
                  className="mb-1 block text-sm font-medium"
                >
                  Order Status
                </label>

                <select
                  id={`status-${order.id}`}
                  value={order.status}
                  disabled={
                    updatingOrderId !== null ||
                    getNextStatuses(order.status).length === 0
                  }
                  onChange={(e) =>
                    handleStatusChange(
                      order.id,
                      e.target.value
                    )
                  }
                  className="rounded-lg border px-3 py-2 disabled:opacity-50"
                >
                  {[
                    order.status,
                    ...getNextStatuses(order.status),
                  ].map((s) => (
                    <option key={s} value={s}>
                      {formatStatus(s)}
                    </option>
                  ))}
                </select>

                {updatingOrderId === order.id && (
                  <p className="mt-1 text-xs text-gray-500">
                    Updating order...
                  </p>
                )}
              </div>

              {/* Customer contact information */}
              <div className="mt-5 rounded-xl border bg-gray-50 p-4">
                <h3 className="font-semibold">
                  Customer Information
                </h3>

                <div className="mt-3 space-y-3">
                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <p className="text-xs text-gray-500">
                        Full Name
                      </p>

                      <p className="break-words font-medium">
                        {order.customer_name ||
                          "No name saved"}
                      </p>
                    </div>

                    {order.customer_name && (
                      <CopyButton text={order.customer_name} />
                    )}
                  </div>

                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <p className="text-xs text-gray-500">
                        Email Address
                      </p>

                      {order.customer_email ? (
                        <a
                          href={`mailto:${encodeURIComponent(
                            order.customer_email
                          )}`}
                          className="break-all text-blue-600 hover:underline"
                        >
                          {order.customer_email}
                        </a>
                      ) : (
                        <p>No email saved</p>
                      )}
                    </div>

                    {order.customer_email && (
                      <CopyButton text={order.customer_email} />
                    )}
                  </div>

                  <div className="flex items-center justify-between gap-3">
                    <div className="min-w-0">
                      <p className="text-xs text-gray-500">
                        Phone Number
                      </p>

                      {order.customer_phone ? (
                        <a
                          href={`tel:${order.customer_phone.replace(
                            /[^\d+]/g,
                            ""
                          )}`}
                          className="text-blue-600 hover:underline"
                        >
                          {order.customer_phone}
                        </a>
                      ) : (
                        <p>No phone number saved</p>
                      )}
                    </div>

                    {order.customer_phone && (
                      <CopyButton text={order.customer_phone} />
                    )}
                  </div>
                </div>
              </div>

              {/* Shipping information */}
              <div className="mt-5">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold">
                    Shipping
                  </h3>

                  {order.shipping_address && (
                    <CopyButton text={address} />
                  )}
                </div>

                <pre className="mt-1 whitespace-pre-wrap text-sm">
                  {address}
                </pre>
              </div>

              {/* Order items */}
              <div className="mt-5">
                <h3 className="font-semibold">Items</h3>

                <div className="mt-2 divide-y">
                  {order.order_items.map((item) => (
                    <div
                      key={item.id}
                      className="flex justify-between gap-3 py-2 text-sm"
                    >
                      <span>
                        {item.product_name} × {item.quantity}
                      </span>

                      <span className="shrink-0">
                        $
                        {(
                          Number(item.price) * item.quantity
                        ).toFixed(2)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </main>
  );
}

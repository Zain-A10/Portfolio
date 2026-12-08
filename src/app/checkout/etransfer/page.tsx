
"use client";

import Link from "next/link";
import { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { supabase } from "../../lib/supabase";

type OrderDetails = {
  orderId: number;
  customerName?: string;
  subtotal?: number;
  tax?: number;
  total: number;
  status: string;
  paymentRequired: boolean;
  paymentEmail?: string;
  transferMessage?: string;
  supportEmail?: string;
  supportPhone?: string;
};

function formatCurrency(amount: number) {
  return new Intl.NumberFormat("en-CA", {
    style: "currency",
    currency: "CAD",
  }).format(amount);
}

function formatStatus(status: string) {
  const statuses: Record<string, string> = {
    pending_payment: "Awaiting Payment",
    paid: "Paid",
    processing: "Processing",
    shipped: "Shipped",
    delivered: "Delivered",
    cancelled: "Cancelled",
  };

  return statuses[status] || status;
}

function CopyButton({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!copied && !failed) return;

    const timeout = window.setTimeout(() => {
      setCopied(false);
      setFailed(false);
    }, 2000);

    return () => window.clearTimeout(timeout);
  }, [copied, failed]);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setFailed(false);
    } catch (error) {
      console.error("Unable to copy:", error);
      setCopied(false);
      setFailed(true);
    }
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      aria-label="Copy payment information"
      aria-live="polite"
      className={`shrink-0 rounded-lg border px-3 py-2 text-sm font-medium transition ${
        copied
          ? "border-green-200 bg-green-50 text-green-700"
          : "border-gray-200 bg-white text-gray-700 hover:bg-gray-100"
      }`}
    >
      {copied ? "Copied!" : failed ? "Copy manually" : "Copy"}
    </button>
  );
}

function EtransferPageContent() {
  const searchParams = useSearchParams();
  const orderId = searchParams.get("order_id");

  const [order, setOrder] = useState<OrderDetails | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    async function loadOrder() {
      setLoading(true);
      setError("");
      setOrder(null);

      try {
        if (!orderId) {
          if (active) {
            setError("No order number was provided.");
          }
          return;
        }

        const {
          data: { session },
        } = await supabase.auth.getSession();

        if (!session) {
          if (active) {
            setError("Please log in to view your order.");
          }
          return;
        }

        const res = await fetch(
          `/api/etransfer/order?order_id=${encodeURIComponent(orderId)}`,
          {
            headers: {
              Authorization: `Bearer ${session.access_token}`,
            },
            cache: "no-store",
          }
        );

        const data = await res.json();

        if (!res.ok) {
          if (active) {
            setError(
              data.error || "Unable to load your order."
            );
          }
          return;
        }

        if (active) {
          setOrder(data);
        }
      } catch (err) {
        console.error("Order lookup error:", err);

        if (active) {
          setError(
            "Something went wrong loading your order."
          );
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    loadOrder();

    return () => {
      active = false;
    };
  }, [orderId]);

  if (loading) {
    return (
      <main className="mx-auto max-w-2xl px-6 py-12">
        <p className="text-gray-600">
          Loading your order...
        </p>
      </main>
    );
  }

  if (error || !order) {
    return (
      <main className="mx-auto max-w-2xl px-6 py-12">
        <h1 className="text-2xl font-bold">
          Order unavailable
        </h1>

        <p className="mt-4 text-red-600">
          {error || "Unable to find your order."}
        </p>

        <Link
          href="/cart"
          className="mt-6 inline-block underline"
        >
          Return to cart
        </Link>
      </main>
    );
  }

  const transferMessage =
    order.transferMessage ||
    (order.customerName
      ? `${order.customerName} - Order #${order.orderId}`
      : `Order #${order.orderId}`);

  const supportPhoneLink =
    order.supportPhone?.replace(/[^\d+]/g, "") || "";

  return (
    <main className="mx-auto max-w-2xl px-4 py-10 sm:px-6 sm:py-12">
      <div className="rounded-2xl border border-gray-200 bg-white p-5 text-gray-900 shadow-sm sm:p-8">

        {/* Order confirmation */}
        <div className="text-center">
          <div className="mx-auto flex h-16 w-16 items-center justify-center rounded-full bg-green-100 text-green-700">
            <svg
              xmlns="http://www.w3.org/2000/svg"
              width="32"
              height="32"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.5"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="m5 12 4 4L19 6" />
            </svg>
          </div>

          <h1 className="mt-4 text-2xl font-bold sm:text-3xl">
            {order.paymentRequired
              ? "Order Successfully Placed!"
              : "Order Details"}
          </h1>

          <p className="mt-2 text-gray-600">
            Wholesale Order #{order.orderId}
          </p>

          <span
            className={`mt-4 inline-block rounded-full px-4 py-1.5 text-sm font-semibold ${
              order.paymentRequired
                ? "bg-yellow-100 text-yellow-800"
                : ["paid", "processing", "shipped", "delivered"].includes(
                    order.status
                  )
                ? "bg-green-100 text-green-800"
                : "bg-gray-100 text-gray-700"
            }`}
          >
            {formatStatus(order.status)}
          </span>
        </div>

        {order.paymentRequired ? (
          <>
            {/* Payment summary */}
            <div className="mt-8 border-y border-gray-200 py-6">
              <p className="text-center text-sm font-medium text-gray-500">
                Total Amount Due
              </p>

              <p className="mt-2 text-center text-4xl font-bold">
                {formatCurrency(order.total)}
              </p>

              <p className="mt-1 text-center text-sm text-gray-500">
                CAD
              </p>

              <div className="mt-6 space-y-3 text-sm">
                {typeof order.subtotal === "number" && (
                  <div className="flex justify-between">
                    <span className="text-gray-600">
                      Subtotal
                    </span>

                    <span className="font-medium">
                      {formatCurrency(order.subtotal)}
                    </span>
                  </div>
                )}

                {typeof order.tax === "number" && (
                  <div className="flex justify-between">
                    <span className="text-gray-600">
                      HST (13%)
                    </span>

                    <span className="font-medium">
                      {formatCurrency(order.tax)}
                    </span>
                  </div>
                )}

                <div className="flex justify-between border-t border-gray-200 pt-3 font-semibold">
                  <span>Total</span>

                  <span>
                    {formatCurrency(order.total)} CAD
                  </span>
                </div>
              </div>
            </div>

            {/* Payment instructions */}
            <div className="mt-8">
              <h2 className="text-xl font-bold">
                Interac e-Transfer Instructions
              </h2>

              <p className="mt-2 text-sm leading-relaxed text-gray-600">
                Please log in to your online or mobile
                banking account and send an Interac
                e-Transfer using the details below.
              </p>

              <div className="mt-5 divide-y divide-gray-200 rounded-xl border border-gray-200 bg-gray-50">

                {/* Recipient email */}
                <div className="p-4">
                  <p className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                    Recipient Email
                  </p>

                  <div className="mt-2 flex items-center justify-between gap-3">
                    <p className="min-w-0 break-all font-semibold">
                      {order.paymentEmail ||
                        "Payment email unavailable"}
                    </p>

                    {order.paymentEmail && (
                      <CopyButton
                        value={order.paymentEmail}
                      />
                    )}
                  </div>
                </div>

                {/* Payment amount */}
                <div className="p-4">
                  <p className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                    Amount to Send
                  </p>

                  <div className="mt-2 flex items-center justify-between gap-3">
                    <p className="text-lg font-bold">
                      {formatCurrency(order.total)} CAD
                    </p>

                    <CopyButton
                      value={order.total.toFixed(2)}
                    />
                  </div>
                </div>

                {/* Transfer message */}
                <div className="p-4">
                  <p className="text-xs font-semibold uppercase tracking-wide text-gray-500">
                    Transfer Message
                  </p>

                  <div className="mt-2 flex items-center justify-between gap-3">
                    <p className="min-w-0 break-words font-semibold">
                      {transferMessage}
                    </p>

                    <CopyButton
                      value={transferMessage}
                    />
                  </div>

                  <p className="mt-3 text-xs leading-relaxed text-gray-500">
                    Please include your full name and
                    order number in the e-Transfer
                    message so we can match your payment
                    to your order.
                  </p>
                </div>
              </div>
            </div>

            {/* Payment verification notice */}
            <div className="mt-6 rounded-xl border border-yellow-200 bg-yellow-50 p-4">
              <h3 className="font-semibold text-yellow-900">
                Important Payment Information
              </h3>

              <p className="mt-2 text-sm leading-relaxed text-yellow-800">
                Your order has been received but has not
                been paid yet. After sending your
                e-Transfer, your order will remain
                pending until we manually verify your
                payment in our business bank account.
              </p>

              <p className="mt-3 text-sm leading-relaxed text-yellow-800">
                Your order will only be processed once
                the full payment has been received and
                verified.
              </p>
            </div>
          </>
        ) : (
          /* Existing order status */
          <div className="mt-8 rounded-xl border border-gray-200 bg-gray-50 p-5">
            <p className="text-sm text-gray-600">
              Order Total
            </p>

            <p className="mt-1 text-2xl font-bold">
              {formatCurrency(order.total)} CAD
            </p>

            <p className="mt-4 font-semibold">
              Order Status: {formatStatus(order.status)}
            </p>

            <p className="mt-2 text-sm leading-relaxed text-gray-600">
              Payment instructions are no longer
              displayed for this order.
            </p>
          </div>
        )}

        {/* Customer support */}
        {(order.supportEmail || order.supportPhone) && (
          <div className="mt-8 border-t border-gray-200 pt-6">
            <h2 className="text-lg font-bold">
              Need Assistance?
            </h2>

            <p className="mt-2 text-sm leading-relaxed text-gray-600">
              If you have any questions about your order
              or payment, please contact us.
            </p>

            <div className="mt-4 space-y-4">
              {order.supportEmail && (
                <div>
                  <p className="text-xs font-medium uppercase tracking-wide text-gray-500">
                    Email
                  </p>

                  <a
                    href={`mailto:${order.supportEmail}`}
                    className="mt-1 inline-block break-all text-sm font-semibold underline-offset-4 hover:underline"
                  >
                    {order.supportEmail}
                  </a>
                </div>
              )}

              {order.supportPhone && (
                <div>
                  <p className="text-xs font-medium uppercase tracking-wide text-gray-500">
                    Phone
                  </p>

                  <a
                    href={`tel:${supportPhoneLink}`}
                    className="mt-1 inline-block text-sm font-semibold underline-offset-4 hover:underline"
                  >
                    {order.supportPhone}
                  </a>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Navigation */}
        <div className="mt-8 flex flex-col gap-3 sm:flex-row">
          <Link
            href="/orders"
            className="flex-1 rounded-full bg-black px-5 py-3 text-center text-sm font-semibold text-white transition hover:bg-gray-800"
          >
            View My Orders
          </Link>

          <Link
            href="/products"
            className="flex-1 rounded-full border border-gray-300 px-5 py-3 text-center text-sm font-semibold transition hover:bg-gray-50"
          >
            Continue Shopping
          </Link>
        </div>

        <p className="mt-6 text-center text-xs text-gray-400">
          Cloud Co Distribution
        </p>
      </div>
    </main>
  );
}

// Suspense boundary required by Next.js for useSearchParams.
export default function EtransferPage() {
  return (
    <Suspense
      fallback={
        <main className="mx-auto max-w-2xl px-6 py-12">
          <p>Loading payment instructions...</p>
        </main>
      }
    >
      <EtransferPageContent />
    </Suspense>
  );
}

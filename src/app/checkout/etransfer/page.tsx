
"use client";

import Link from "next/link";
import { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import { supabase } from "../../lib/supabase";

type OrderDetails = {
  orderId: number;
  subtotal?: number;
  tax?: number;
  total: number;
  status: string;
  paymentRequired: boolean;
  paymentEmail?: string;
};

function EtransferPageContent() {
  const searchParams = useSearchParams();
  const orderId = searchParams.get("order_id");

  const [order, setOrder] = useState<OrderDetails | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    async function loadOrder() {
      try {
        if (!orderId) {
          setError("No order number was provided.");
          return;
        }

        const {
          data: { session },
        } = await supabase.auth.getSession();

        if (!session) {
          setError("Please log in to view your order.");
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
          setError(data.error || "Unable to load your order.");
          return;
        }

        setOrder(data);
      } catch (err) {
        console.error("Order lookup error:", err);
        setError("Something went wrong loading your order.");
      } finally {
        setLoading(false);
      }
    }

    loadOrder();
  }, [orderId]);

  if (loading) {
    return (
      <main className="mx-auto max-w-2xl px-6 py-12">
        <p>Loading your order...</p>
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

  return (
    <main className="mx-auto max-w-2xl px-6 py-12">
      <div className="rounded-2xl border bg-white p-6 shadow-sm">
        <h1 className="text-3xl font-bold">
          Wholesale Order #{order.orderId}
        </h1>

        <p className="mt-3 text-gray-600">
          Your order has been received.
        </p>

        {order.paymentRequired ? (
          <>
            <div className="mt-6 rounded-xl bg-yellow-50 p-4">
              <p className="font-semibold text-yellow-900">
                Awaiting e-Transfer Payment
              </p>

              <p className="mt-2 text-sm text-yellow-800">
                Your order is not paid yet. Please send
                payment using the instructions below.
              </p>
            </div>

            <div className="mt-6 space-y-2">
              <p className="text-sm text-gray-600">
                Amount to send
              </p>

              <p className="text-3xl font-bold">
                ${order.total.toFixed(2)} CAD
              </p>

              <p className="pt-4 text-sm text-gray-600">
                Send Interac e-Transfer to:
              </p>

              <p className="break-all text-lg font-semibold">
                {order.paymentEmail}
              </p>

              <p className="pt-4 text-sm text-gray-600">
                Include this order number in the
                transfer message:
              </p>

              <p className="text-xl font-bold">
                #{order.orderId}
              </p>
            </div>

            <div className="mt-6 rounded-xl bg-gray-50 p-4 text-sm text-gray-700">
              After sending your e-Transfer, your order
              will remain pending until we verify the
              payment in our business bank account.
            </div>
          </>
        ) : (
          <div className="mt-6 rounded-xl bg-gray-50 p-4">
            <p className="font-semibold">
              Order status: {order.status}
            </p>

            <p className="mt-2 text-sm text-gray-600">
              Payment instructions are no longer
              displayed for this order.
            </p>
          </div>
        )}

        <div className="mt-8 flex flex-wrap gap-4">
          <Link
            href="/account/orders"
            className="rounded-full bg-black px-5 py-2.5 text-white"
          >
            View My Orders
          </Link>

          <Link
            href="/"
            className="rounded-full border px-5 py-2.5"
          >
            Continue Shopping
          </Link>
        </div>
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

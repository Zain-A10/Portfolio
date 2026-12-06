
"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { useCart } from "../components/CartProvider";
import { supabase } from "../lib/supabase";

export default function CartPage() {
  const { cart, removeFromCart, clearCart } = useCart();
  const [message, setMessage] = useState("");
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [isLoggedIn, setIsLoggedIn] = useState<boolean | null>(null);

  // Keep the same request ID for retries of the same cart.
  const checkoutRequestRef = useRef<{
    cartKey: string;
    requestId: string;
  } | null>(null);

  const subtotalCents = cart.reduce(
    (sum, item) =>
      sum + Math.round(Number(item.price) * 100) * item.quantity,
    0
  );

  const taxCents = Math.round(subtotalCents * 0.13);
  const totalCents = subtotalCents + taxCents;

  const subtotal = subtotalCents / 100;
  const tax = taxCents / 100;
  const total = totalCents / 100;

  useEffect(() => {
    async function checkUser() {
      const {
        data: { user },
      } = await supabase.auth.getUser();

      setIsLoggedIn(!!user);
    }

    checkUser();
  }, []);

  async function handleCheckout() {
    if (isSubmitting) return;

    setMessage("");

    if (cart.length === 0) {
      setMessage("Your cart is empty.");
      return;
    }

    setIsSubmitting(true);

    try {
      const {
        data: { session },
      } = await supabase.auth.getSession();

      if (!session) {
        setMessage("You must be logged in.");
        return;
      }

      // Generate once per cart and reuse on retries.
      const cartKey = JSON.stringify({
        userId: session.user.id,
        items: cart
          .map((item) => ({
            id: item.id,
            quantity: item.quantity,
          }))
          .sort((a, b) => a.id - b.id),
      });

      if (
        !checkoutRequestRef.current ||
        checkoutRequestRef.current.cartKey !== cartKey
      ) {
        checkoutRequestRef.current = {
          cartKey,
          requestId: crypto.randomUUID(),
        };
      }

      const res = await fetch("/api/checkout", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${session.access_token}`,
        },
        body: JSON.stringify({
          cart: cart.map((item) => ({
            id: item.id,
            quantity: item.quantity,
          })),
          checkoutRequestId:
            checkoutRequestRef.current.requestId,
        }),
      });

      const data = await res.json();

      if (!res.ok) {
        setMessage(data.error || "Checkout failed.");
        return;
      }

      if (
        !Number.isSafeInteger(data.orderId) ||
        data.orderId <= 0
      ) {
        setMessage("Invalid order confirmation. Please contact support.");
        return;
      }

      // The order has been created, but is NOT paid yet.
      clearCart();

      window.location.href =
        `/checkout/etransfer?order_id=${data.orderId}`;
    } catch (error) {
      console.error("Checkout error:", error);
      setMessage(
        "Unable to confirm your order. Please retry using the same cart."
      );
    } finally {
      setIsSubmitting(false);
    }
  }

  return (
    <main className="mx-auto max-w-4xl px-6 py-10">
      <h1 className="text-3xl font-bold">Cart</h1>

      {message && (
        <p className="mt-4 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-700">
          {message}
        </p>
      )}

      {cart.length === 0 ? (
        <p className="mt-4 text-gray-600">Your cart is empty.</p>
      ) : (
        <div className="mt-6 space-y-4">
          {cart.map((item) => (
            <div
              key={item.id}
              className="flex items-center justify-between rounded-2xl border bg-white p-5 shadow-sm"
            >
              <div>
                <h2 className="font-semibold">{item.name}</h2>
                <p className="text-sm text-gray-600">
                  ${Number(item.price).toFixed(2)} CAD ×{" "}
                  {item.quantity}
                </p>
              </div>

              <button
                onClick={() => removeFromCart(item.id)}
                disabled={isSubmitting}
                className="rounded-full border px-4 py-2 text-sm hover:bg-gray-50 disabled:opacity-50"
              >
                Remove
              </button>
            </div>
          ))}

          <div className="rounded-2xl border bg-white p-5 shadow-sm">
            <div className="space-y-1">
              <p className="text-sm text-gray-600">
                Subtotal: ${subtotal.toFixed(2)} CAD
              </p>
              <p className="text-sm text-gray-600">
                Estimated HST (13%): ${tax.toFixed(2)} CAD
              </p>
              <p className="text-xl font-bold">
                Estimated Total: ${total.toFixed(2)} CAD
              </p>
              <p className="text-xs text-gray-500">
                Final amount is calculated using current product
                prices on the server.
              </p>
            </div>

            <div className="mt-4 flex flex-wrap gap-3">
              {isLoggedIn ? (
                <button
                  onClick={handleCheckout}
                  disabled={isSubmitting}
                  className="rounded-full bg-black px-5 py-2.5 text-white disabled:opacity-50"
                >
                  {isSubmitting
                    ? "Placing Order..."
                    : "Place Wholesale Order"}
                </button>
              ) : (
                <Link
                  href="/auth"
                  className="rounded-full bg-black px-5 py-2.5 text-white"
                >
                  Log in to Checkout
                </Link>
              )}

              <button
                onClick={() => {
                  checkoutRequestRef.current = null;
                  clearCart();
                }}
                disabled={isSubmitting}
                className="rounded-full border px-5 py-2.5 disabled:opacity-50"
              >
                Clear Cart
              </button>
            </div>

            {isLoggedIn === false && (
              <p className="mt-3 text-sm text-gray-600">
                You need to log in before placing an order.
              </p>
            )}

            <p className="mt-3 text-sm text-gray-500">
              Payment instructions will be provided after your
              wholesale order is submitted. Orders are not
              considered paid until payment is verified.
            </p>
          </div>
        </div>
      )}
    </main>
  );
}

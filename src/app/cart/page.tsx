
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

  // Customer contact information
  const [customerName, setCustomerName] = useState("");
  const [customerEmail, setCustomerEmail] = useState("");
  const [customerPhone, setCustomerPhone] = useState("");

  // Shipping address information
  const [streetAddress, setStreetAddress] = useState("");
  const [city, setCity] = useState("");
  const [postalCode, setPostalCode] = useState("");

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

      if (user) {
        setCustomerEmail(user.email || "");
      }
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

    const name = customerName.trim();
    const email = customerEmail.trim();
    const phone = customerPhone.trim();

    const address = streetAddress.trim();
    const shippingCity = city.trim();

    const normalizedPostalCode = postalCode
      .toUpperCase()
      .replace(/\s/g, "");

    // Validate customer information.
    if (name.length < 2 || name.length > 150) {
      setMessage("Please enter a valid full name.");
      return;
    }

    if (
      email.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
    ) {
      setMessage("Please enter a valid email address.");
      return;
    }

    const phoneDigits = phone.replace(/\D/g, "");

    if (
      phone.length > 30 ||
      phoneDigits.length < 10 ||
      phoneDigits.length > 15 ||
      !/^[+\d\s().-]+$/.test(phone)
    ) {
      setMessage("Please enter a valid phone number.");
      return;
    }

    // Validate shipping address.
    if (address.length < 3 || address.length > 200) {
      setMessage("Please enter a valid street address.");
      return;
    }

    if (shippingCity.length < 2 || shippingCity.length > 100) {
      setMessage("Please enter a valid city.");
      return;
    }

    // Ontario postal codes begin with K, L, M, N or P.
    if (
      !/^[KLMNP]\d[ABCEGHJ-NPRSTV-Z]\d[ABCEGHJ-NPRSTV-Z]\d$/.test(
        normalizedPostalCode
      )
    ) {
      setMessage("Please enter a valid Ontario postal code.");
      return;
    }

    const formattedPostalCode =
      normalizedPostalCode.slice(0, 3) +
      " " +
      normalizedPostalCode.slice(3);

    const shippingAddress = {
      line1: address,
      line2: "",
      city: shippingCity,
      state: "Ontario",
      postal_code: formattedPostalCode,
      country: "Canada",
    };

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

          customerName: name,
          customerEmail: email,
          customerPhone: phone,
          shippingAddress,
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
        setMessage(
          "Invalid order confirmation. Please contact support."
        );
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
        <p
          role="alert"
          className="mt-4 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-700"
        >
          {message}
        </p>
      )}

      {cart.length === 0 ? (
        <p className="mt-4 text-gray-600">
          Your cart is empty.
        </p>
      ) : (
        <div className="mt-6 space-y-4">
          {cart.map((item) => (
            <div
              key={item.id}
              className="flex items-center justify-between rounded-2xl border bg-white p-5 shadow-sm"
            >
              <div>
                <h2 className="font-semibold">
                  {item.name}
                </h2>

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

          {/* Customer contact information */}
          {isLoggedIn && (
            <div className="rounded-2xl border bg-white p-5 shadow-sm">
              <h2 className="text-xl font-bold">
                Customer Information
              </h2>

              <p className="mt-2 text-sm text-gray-600">
                Please provide your contact information so
                we can reach you regarding your order,
                payment, or delivery.
              </p>

              <div className="mt-5 space-y-4">
                <div>
                  <label
                    htmlFor="customerName"
                    className="mb-1 block text-sm font-medium"
                  >
                    Full Name *
                  </label>

                  <input
                    id="customerName"
                    type="text"
                    autoComplete="name"
                    value={customerName}
                    onChange={(e) =>
                      setCustomerName(e.target.value)
                    }
                    placeholder="Enter your full name"
                    maxLength={150}
                    disabled={isSubmitting}
                    required
                    className="w-full rounded-lg border px-4 py-3 text-sm outline-none focus:border-black disabled:opacity-50"
                  />
                </div>

                <div>
                  <label
                    htmlFor="customerEmail"
                    className="mb-1 block text-sm font-medium"
                  >
                    Email Address *
                  </label>

                  <input
                    id="customerEmail"
                    type="email"
                    autoComplete="email"
                    value={customerEmail}
                    onChange={(e) =>
                      setCustomerEmail(e.target.value)
                    }
                    placeholder="Enter your email address"
                    maxLength={254}
                    disabled={isSubmitting}
                    required
                    className="w-full rounded-lg border px-4 py-3 text-sm outline-none focus:border-black disabled:opacity-50"
                  />
                </div>

                <div>
                  <label
                    htmlFor="customerPhone"
                    className="mb-1 block text-sm font-medium"
                  >
                    Phone Number *
                  </label>

                  <input
                    id="customerPhone"
                    type="tel"
                    autoComplete="tel"
                    value={customerPhone}
                    onChange={(e) =>
                      setCustomerPhone(e.target.value)
                    }
                    placeholder="(416) 555-0123"
                    maxLength={30}
                    disabled={isSubmitting}
                    required
                    className="w-full rounded-lg border px-4 py-3 text-sm outline-none focus:border-black disabled:opacity-50"
                  />
                </div>
              </div>

              <p className="mt-4 text-xs text-gray-500">
                Your contact information will be used to
                communicate with you regarding your order.
              </p>
            </div>
          )}

          {/* Shipping address information */}
          {isLoggedIn && (
            <div className="rounded-2xl border bg-white p-5 shadow-sm">
              <h2 className="text-xl font-bold">
                Shipping Address
              </h2>

              <p className="mt-2 text-sm text-gray-600">
                Please enter the address where you would
                like your order delivered.
              </p>

              <div className="mt-5 space-y-4">
                <div>
                  <label
                    htmlFor="streetAddress"
                    className="mb-1 block text-sm font-medium"
                  >
                    Street Address *
                  </label>

                  <input
                    id="streetAddress"
                    type="text"
                    autoComplete="shipping street-address"
                    value={streetAddress}
                    onChange={(e) =>
                      setStreetAddress(e.target.value)
                    }
                    placeholder="123 Main Street, Unit 4"
                    maxLength={200}
                    disabled={isSubmitting}
                    required
                    className="w-full rounded-lg border px-4 py-3 text-sm outline-none focus:border-black disabled:opacity-50"
                  />
                </div>

                <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="city"
                      className="mb-1 block text-sm font-medium"
                    >
                      City *
                    </label>

                    <input
                      id="city"
                      type="text"
                      autoComplete="shipping address-level2"
                      value={city}
                      onChange={(e) =>
                        setCity(e.target.value)
                      }
                      placeholder="Enter your city"
                      maxLength={100}
                      disabled={isSubmitting}
                      required
                      className="w-full rounded-lg border px-4 py-3 text-sm outline-none focus:border-black disabled:opacity-50"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="postalCode"
                      className="mb-1 block text-sm font-medium"
                    >
                      Postal Code *
                    </label>

                    <input
                      id="postalCode"
                      type="text"
                      autoComplete="shipping postal-code"
                      autoCapitalize="characters"
                      value={postalCode}
                      onChange={(e) =>
                        setPostalCode(
                          e.target.value.toUpperCase()
                        )
                      }
                      placeholder="L9R 1A1"
                      maxLength={7}
                      disabled={isSubmitting}
                      required
                      className="w-full rounded-lg border px-4 py-3 text-sm outline-none focus:border-black disabled:opacity-50"
                    />
                  </div>
                </div>

                <div className="rounded-lg bg-gray-50 px-4 py-3">
                  <p className="text-sm font-medium">
                    Ontario, Canada
                  </p>

                  <p className="mt-1 text-xs text-gray-500">
                    We currently only ship within Ontario.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* Order summary */}
          <div className="rounded-2xl border bg-white p-5 shadow-sm">
            <h2 className="mb-4 text-xl font-bold">
              Order Summary
            </h2>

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
                Final amount is calculated using current
                product prices on the server.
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
              ) : isLoggedIn === false ? (
                <Link
                  href="/auth"
                  className="rounded-full bg-black px-5 py-2.5 text-white"
                >
                  Log in to Checkout
                </Link>
              ) : (
                <p className="text-sm text-gray-500">
                  Checking login status...
                </p>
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
              Payment instructions will be provided after
              your wholesale order is submitted. Orders
              are not considered paid until payment is
              verified.
            </p>
          </div>
        </div>
      )}
    </main>
  );
}

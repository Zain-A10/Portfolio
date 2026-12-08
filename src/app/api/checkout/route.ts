
import { NextResponse } from "next/server";
import { supabase } from "../../lib/supabase";
import { createClient } from "@supabase/supabase-js";
import { sendOrderNotification } from "../../lib/orderNotification";

export const runtime = "nodejs";

type CartItem = {
  id: number;
  quantity: number;
};

const supabaseAdmin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.SUPABASE_SERVICE_ROLE_KEY!,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  }
);

export async function POST(req: Request) {
  try {
    // Temporarily disable new order submissions.
    if (process.env.CHECKOUT_ENABLED !== "true") {
      return NextResponse.json(
        {
          error: "Online ordering is temporarily unavailable.",
        },
        { status: 503 }
      );
    }

    // Verify the customer's login.
    const authHeader = req.headers.get("authorization");

    if (!authHeader?.startsWith("Bearer ")) {
      return NextResponse.json(
        { error: "You must be logged in." },
        { status: 401 }
      );
    }

    const token = authHeader.slice(7);

    const {
      data: { user },
      error: userError,
    } = await supabase.auth.getUser(token);

    if (userError || !user) {
      return NextResponse.json(
        { error: "Invalid or expired login." },
        { status: 401 }
      );
    }

    // Read the checkout request.
    const body = await req.json();

    if (!body || typeof body !== "object") {
      return NextResponse.json(
        { error: "Invalid checkout request." },
        { status: 400 }
      );
    }

    const cart = body.cart as CartItem[];
    const checkoutRequestId = body.checkoutRequestId;

    // Read customer contact information.
    const customerName =
      typeof body.customerName === "string"
        ? body.customerName.trim()
        : "";

    const customerEmail =
      typeof body.customerEmail === "string"
        ? body.customerEmail.trim()
        : "";

    const customerPhone =
      typeof body.customerPhone === "string"
        ? body.customerPhone.trim()
        : "";

    // Validate customer name.
    if (
      customerName.length < 2 ||
      customerName.length > 150
    ) {
      return NextResponse.json(
        { error: "Please enter a valid full name." },
        { status: 400 }
      );
    }

    // Validate customer email.
    if (
      customerEmail.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(customerEmail)
    ) {
      return NextResponse.json(
        { error: "Please enter a valid email address." },
        { status: 400 }
      );
    }

    // Validate customer phone number.
    const phoneDigits = customerPhone.replace(/\D/g, "");

    if (
      customerPhone.length > 30 ||
      phoneDigits.length < 10 ||
      phoneDigits.length > 15 ||
      !/^[+\d\s().-]+$/.test(customerPhone)
    ) {
      return NextResponse.json(
        { error: "Please enter a valid phone number." },
        { status: 400 }
      );
    }

    // Read shipping address information.
    const rawAddress = body.shippingAddress;

    if (
      !rawAddress ||
      typeof rawAddress !== "object" ||
      Array.isArray(rawAddress)
    ) {
      return NextResponse.json(
        { error: "Shipping address is required." },
        { status: 400 }
      );
    }

    const streetAddress =
      typeof rawAddress.line1 === "string"
        ? rawAddress.line1.trim()
        : "";

    const city =
      typeof rawAddress.city === "string"
        ? rawAddress.city.trim()
        : "";

    const postalCode =
      typeof rawAddress.postal_code === "string"
        ? rawAddress.postal_code
            .toUpperCase()
            .replace(/\s/g, "")
        : "";

    // Validate street address.
    if (
      streetAddress.length < 3 ||
      streetAddress.length > 200
    ) {
      return NextResponse.json(
        { error: "Please enter a valid street address." },
        { status: 400 }
      );
    }

    // Validate city.
    if (city.length < 2 || city.length > 100) {
      return NextResponse.json(
        { error: "Please enter a valid city." },
        { status: 400 }
      );
    }

    // Validate Ontario postal code format.
    if (
      !/^[KLMNP]\d[ABCEGHJ-NPRSTV-Z]\d[ABCEGHJ-NPRSTV-Z]\d$/.test(
        postalCode
      )
    ) {
      return NextResponse.json(
        { error: "Please enter a valid Ontario postal code." },
        { status: 400 }
      );
    }

    // Only accept Ontario, Canada.
    if (
      rawAddress.state !== "Ontario" ||
      rawAddress.country !== "Canada"
    ) {
      return NextResponse.json(
        { error: "Shipping is only available within Ontario." },
        { status: 400 }
      );
    }

    // Format the postal code.
    const formattedPostalCode =
      postalCode.slice(0, 3) +
      " " +
      postalCode.slice(3);

    // Construct the validated shipping address.
    const shippingAddress = {
      line1: streetAddress,
      line2: "",
      city,
      state: "Ontario",
      postal_code: formattedPostalCode,
      country: "Canada",
    };

    // Validate the unique checkout request ID.
    if (
      typeof checkoutRequestId !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
        checkoutRequestId
      )
    ) {
      return NextResponse.json(
        { error: "Invalid checkout request ID." },
        { status: 400 }
      );
    }

    // Validate the cart.
    if (
      !Array.isArray(cart) ||
      cart.length === 0 ||
      cart.length > 50
    ) {
      return NextResponse.json(
        { error: "Invalid or empty cart." },
        { status: 400 }
      );
    }

    // Validate product IDs and quantities.
    const quantities = new Map<number, number>();

    for (const item of cart) {
      if (
        !item ||
        !Number.isSafeInteger(item.id) ||
        item.id <= 0 ||
        !Number.isSafeInteger(item.quantity) ||
        item.quantity < 1 ||
        item.quantity > 99
      ) {
        return NextResponse.json(
          { error: "Invalid product or quantity." },
          { status: 400 }
        );
      }

      const newQuantity =
        (quantities.get(item.id) ?? 0) + item.quantity;

      if (newQuantity > 99) {
        return NextResponse.json(
          { error: "Maximum quantity is 99 per product." },
          { status: 400 }
        );
      }

      quantities.set(item.id, newQuantity);
    }

    const productIds = Array.from(quantities.keys());

    // Retrieve trusted product information from Supabase.
    const { data: products, error: productsError } =
      await supabaseAdmin
        .from("products")
        .select("id, name, price, in_stock")
        .in("id", productIds);

    if (productsError || !products) {
      console.error("Product lookup error:", productsError);

      return NextResponse.json(
        { error: "Unable to verify products." },
        { status: 500 }
      );
    }

    if (products.length !== productIds.length) {
      return NextResponse.json(
        { error: "One or more products were not found." },
        { status: 400 }
      );
    }

    let subtotalCents = 0;

    const verifiedCart: {
      id: number;
      name: string;
      price: number;
      quantity: number;
    }[] = [];

    for (const product of products) {
      if (!product.in_stock) {
        return NextResponse.json(
          { error: `${product.name} is out of stock.` },
          { status: 400 }
        );
      }

      const quantity = quantities.get(product.id)!;
      const price = Number(product.price);
      const priceCents = Math.round(price * 100);

      if (
        !Number.isFinite(price) ||
        !Number.isSafeInteger(priceCents) ||
        priceCents <= 0
      ) {
        return NextResponse.json(
          { error: `Invalid price for ${product.name}.` },
          { status: 400 }
        );
      }

      subtotalCents += priceCents * quantity;

      verifiedCart.push({
        id: product.id,
        name: product.name,
        price: priceCents / 100,
        quantity,
      });
    }

    if (!Number.isSafeInteger(subtotalCents)) {
      return NextResponse.json(
        { error: "Cart total is too large." },
        { status: 400 }
      );
    }

    // Calculate Ontario HST.
    const taxCents = Math.round(subtotalCents * 0.13);
    const totalCents = subtotalCents + taxCents;

    if (!Number.isSafeInteger(totalCents)) {
      return NextResponse.json(
        { error: "Order total is too large." },
        { status: 400 }
      );
    }

    // Create the order, contact information,
    // shipping address and order items atomically.
    const { data: orderId, error: orderError } =
      await supabaseAdmin.rpc("create_etransfer_order", {
        p_user_id: user.id,
        p_subtotal: subtotalCents / 100,
        p_tax: taxCents / 100,
        p_total: totalCents / 100,
        p_items: verifiedCart,
        p_checkout_request_id: checkoutRequestId,
        p_customer_name: customerName,
        p_customer_email: customerEmail,
        p_customer_phone: customerPhone,
        p_shipping_address: shippingAddress,
      });

    if (orderError) {
      console.error(
        "E-transfer order creation failed:",
        orderError
      );

      return NextResponse.json(
        { error: "Unable to place your order." },
        { status: 500 }
      );
    }

    // Verify that a valid order ID was returned.
    if (
      !Number.isSafeInteger(orderId) ||
      orderId <= 0
    ) {
      console.error("Invalid order ID returned:", orderId);

      return NextResponse.json(
        { error: "Unable to confirm your order." },
        { status: 500 }
      );
    }

    let confirmedTotal = totalCents / 100;
    let confirmedStatus = "pending_payment";

    // Retrieve the saved order details for notification.
    // Email failures must not undo a successfully created order.
    try {
      const { data: savedOrder, error: savedOrderError } =
        await supabaseAdmin
          .from("orders")
          .select(`
            id,
            status,
            customer_name,
            customer_email,
            customer_phone,
            shipping_address,
            subtotal,
            tax,
            total,
            order_items (
              product_id,
              product_name,
              price,
              quantity
            )
          `)
          .eq("id", orderId)
          .eq("user_id", user.id)
          .single();

      if (savedOrderError || !savedOrder) {
        console.error(
          "Unable to retrieve order for notification:",
          savedOrderError
        );
      } else {
        confirmedTotal = Number(savedOrder.total);
        confirmedStatus = savedOrder.status;

        // Only send notifications for pending payments.
        if (savedOrder.status === "pending_payment") {
          await sendOrderNotification({
            orderId: savedOrder.id,
            customerName: savedOrder.customer_name ?? "",
            customerEmail: savedOrder.customer_email ?? "",
            customerPhone: savedOrder.customer_phone ?? "",
            shippingAddress:
              savedOrder.shipping_address ?? null,
            subtotal: Number(savedOrder.subtotal),
            tax: Number(savedOrder.tax),
            total: Number(savedOrder.total),
            items: savedOrder.order_items.map((item) => ({
              id: item.product_id,
              name: item.product_name,
              price: Number(item.price),
              quantity: item.quantity,
            })),
          });
        }
      }
    } catch (notificationError) {
      console.error(
        "Order notification failed:",
        notificationError
      );
    }

    // Return the order confirmation to the customer.
    return NextResponse.json({
      orderId,
      total: confirmedTotal,
      paymentMethod: "etransfer",
      status: confirmedStatus,
    });
  } catch (error) {
    console.error("Checkout error:", error);

    return NextResponse.json(
      { error: "Failed to place order." },
      { status: 500 }
    );
  }
}

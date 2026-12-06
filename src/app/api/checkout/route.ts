
import { NextResponse } from "next/server";
import { supabase } from "../../lib/supabase";
import { createClient } from "@supabase/supabase-js";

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

    // Read the cart and unique checkout request ID.
    const body = await req.json();
    const cart = body.cart as CartItem[];
    const checkoutRequestId = body.checkoutRequestId;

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

    if (!Array.isArray(cart) || cart.length === 0 || cart.length > 50) {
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

    // Temporary Ontario HST calculation.
    // Confirm applicable tax rules before launch.
    const taxCents = Math.round(subtotalCents * 0.13);
    const totalCents = subtotalCents + taxCents;

    if (!Number.isSafeInteger(totalCents)) {
      return NextResponse.json(
        { error: "Order total is too large." },
        { status: 400 }
      );
    }

    // Create the order and its items in one database transaction.
    const { data: orderId, error: orderError } =
      await supabaseAdmin.rpc("create_etransfer_order", {
        p_user_id: user.id,
        p_subtotal: subtotalCents / 100,
        p_tax: taxCents / 100,
        p_total: totalCents / 100,
        p_items: verifiedCart,
        p_checkout_request_id: checkoutRequestId,
      });

    if (orderError) {
      console.error("E-transfer order creation failed:", orderError);
      return NextResponse.json(
        { error: "Unable to place your order." },
        { status: 500 }
      );
    }

    return NextResponse.json({
      orderId,
      total: totalCents / 100,
      paymentMethod: "etransfer",
      status: "pending_payment",
    });
  } catch (error) {
    console.error("Checkout error:", error);
    return NextResponse.json(
      { error: "Failed to place order." },
      { status: 500 }
    );
  }
}

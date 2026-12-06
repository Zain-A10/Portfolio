
import { NextResponse } from "next/server";
import { supabase } from "../../../lib/supabase";
import { supabaseAdmin } from "../../../lib/supabaseAdmin";

export const runtime = "nodejs";

export async function GET(req: Request) {
  try {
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
      error: authError,
    } = await supabase.auth.getUser(token);

    if (authError || !user) {
      return NextResponse.json(
        { error: "Invalid or expired login." },
        { status: 401 }
      );
    }

    const url = new URL(req.url);
    const orderIdRaw = url.searchParams.get("order_id");
    const orderId = Number(orderIdRaw);

    if (
      !orderIdRaw ||
      !Number.isSafeInteger(orderId) ||
      orderId <= 0
    ) {
      return NextResponse.json(
        { error: "Invalid order number." },
        { status: 400 }
      );
    }

    // Only retrieve an order belonging to the logged-in user.
    const { data: order, error: orderError } =
      await supabaseAdmin
        .from("orders")
        .select("id, user_id, subtotal, tax, total, status")
        .eq("id", orderId)
        .eq("user_id", user.id)
        .single();

    if (orderError || !order) {
      return NextResponse.json(
        { error: "Order not found." },
        { status: 404 }
      );
    }

    if (order.status !== "pending_payment") {
      return NextResponse.json({
        orderId: order.id,
        status: order.status,
        total: Number(order.total),
        paymentRequired: false,
      });
    }

    const paymentEmail = process.env.ETRANSFER_EMAIL;

    if (!paymentEmail) {
      console.error("ETRANSFER_EMAIL is not configured.");

      return NextResponse.json(
        { error: "Payment instructions are unavailable." },
        { status: 500 }
      );
    }

    return NextResponse.json({
      orderId: order.id,
      subtotal: Number(order.subtotal),
      tax: Number(order.tax),
      total: Number(order.total),
      status: order.status,
      paymentRequired: true,
      paymentEmail,
    });
  } catch (error) {
    console.error("E-transfer order lookup failed:", error);

    return NextResponse.json(
      { error: "Unable to retrieve order." },
      { status: 500 }
    );
  }
}


import "server-only";
import { resend } from "./email";

type ShippingAddress = {
  line1?: string;
  line2?: string;
  city?: string;
  state?: string;
  postal_code?: string;
  country?: string;
};

type OrderNotification = {
  orderId: number;
  customerName: string;
  customerEmail: string;
  customerPhone: string;
  shippingAddress?: ShippingAddress | null;
  subtotal: number;
  tax: number;
  total: number;
  items: {
    id: number;
    name: string;
    price: number;
    quantity: number;
  }[];
};

function escapeHtml(value: unknown) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export async function sendOrderNotification(
  order: OrderNotification
) {
  try {
    const from = process.env.STORE_EMAIL;
    const to = process.env.ADMIN_EMAIL;

    if (!from || !to) {
      console.error("Missing order notification email settings.");
      return false;
    }

    const address = order.shippingAddress;

    const addressLines = address
      ? [
          address.line1,
          address.line2,
          [address.city, address.state]
            .filter(Boolean)
            .join(", "),
          [address.postal_code, address.country]
            .filter(Boolean)
            .join(", "),
        ]
          .filter(Boolean)
          .map((line) => escapeHtml(line))
          .join("<br />")
      : "";

    const shippingAddressHtml =
      addressLines || "Shipping address not provided.";

    const { error } = await resend.emails.send(
      {
        from,
        to,
        subject: `New Wholesale Order #${order.orderId} - Pending Payment`,
        html: `
          <div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto; color: #222;">

            <h1 style="font-size: 24px;">
              Cloud Co Distribution
            </h1>

            <h2>New Wholesale Order #${order.orderId}</h2>

            <p>A new wholesale order has been placed.</p>

            <div style="background: #fff7df; padding: 16px; border-radius: 8px;">
              <strong>Payment Method:</strong> Interac e-Transfer<br />
              <strong>Payment Status at Order Creation:</strong> Pending Payment
            </div>

            <h3>Customer Information</h3>

            <p>
              <strong>Name:</strong>
              ${escapeHtml(order.customerName)}
            </p>

            <p>
              <strong>Email:</strong>
              ${escapeHtml(order.customerEmail)}
            </p>

            <p>
              <strong>Phone:</strong>
              ${escapeHtml(order.customerPhone)}
            </p>

            <hr />

            <h3>Shipping Address</h3>

            <div style="background: #f5f5f5; padding: 16px; border-radius: 8px; line-height: 1.7;">
              ${shippingAddressHtml}
            </div>

            <hr />

            <h3>Order Items</h3>

            <table style="width: 100%; border-collapse: collapse;">
              <thead>
                <tr>
                  <th style="text-align: left; padding: 8px;">
                    Product
                  </th>
                  <th style="text-align: center; padding: 8px;">
                    Qty
                  </th>
                  <th style="text-align: right; padding: 8px;">
                    Total
                  </th>
                </tr>
              </thead>

              <tbody>
                ${order.items
                  .map(
                    (item) => `
                      <tr style="border-bottom: 1px solid #ddd;">
                        <td style="padding: 8px;">
                          ${escapeHtml(item.name)}
                        </td>
                        <td style="text-align: center; padding: 8px;">
                          ${item.quantity}
                        </td>
                        <td style="text-align: right; padding: 8px;">
                          $${(item.price * item.quantity).toFixed(2)}
                        </td>
                      </tr>
                    `
                  )
                  .join("")}
              </tbody>
            </table>

            <h3>Order Summary</h3>

            <p>
              <strong>Subtotal:</strong>
              $${order.subtotal.toFixed(2)} CAD
            </p>

            <p>
              <strong>HST (13%):</strong>
              $${order.tax.toFixed(2)} CAD
            </p>

            <p style="font-size: 20px;">
              <strong>Total:
                $${order.total.toFixed(2)} CAD
              </strong>
            </p>

            <hr />

            <p>
              Verify the full payment in your business
              bank account before marking this order
              as paid or processing it.
            </p>

            <a
              href="https://www.cloudcoredistribution.ca/admin"
              style="display: inline-block; background: #000; color: #fff; padding: 12px 20px; text-decoration: none; border-radius: 6px;"
            >
              View Admin Dashboard
            </a>

            <p style="font-size: 12px; color: #777; margin-top: 24px;">
              Automated order notification from
              Cloud Co Distribution.
            </p>

          </div>
        `,
      },
      {
        idempotencyKey: `etransfer-order-${order.orderId}`,
      }
    );

    if (error) {
      console.error("Order notification failed:", error);
      return false;
    }

    return true;
  } catch (error) {
    console.error("Order notification failed:", error);
    return false;
  }
}

import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Subscription",
  description: "Customer subscription portal",
  referrer: "no-referrer",
  robots: {
    index: false,
    follow: false,
    nocache: true,
    googleBot: { index: false, follow: false, noimageindex: true },
  },
};

export default function SubscriptionLayout({ children }: { children: React.ReactNode }) {
  return children;
}

export function generateStaticParams() {
  return [{ id: "_" }];
}

export default function UserIdLayout({ children }: { children: React.ReactNode }) {
  return children;
}

export function generateStaticParams() {
  return [{ token: "_" }];
}

export default function SubTokenLayout({ children }: { children: React.ReactNode }) {
  return children;
}


import { viewportLockBootstrapScript } from "@/lib/app-viewport";

export function ViewportLockBootstrap() {
  return (
    <script
      dangerouslySetInnerHTML={{
        __html: viewportLockBootstrapScript(),
      }}
    />
  );
}

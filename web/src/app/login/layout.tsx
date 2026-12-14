import { panelLatinFont } from "@/lib/panel-typography";
import styles from "./surface.module.css";

export default function LoginLayout({ children }: { children: React.ReactNode }) {
  return <div data-auth-surface className={`apd-neo-tokens ${panelLatinFont.variable} ${styles.surface}`}>{children}</div>;
}

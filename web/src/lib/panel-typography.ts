import { Poppins } from "next/font/google";

export const panelLatinFont = Poppins({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-panel-latin",
  display: "swap",
});

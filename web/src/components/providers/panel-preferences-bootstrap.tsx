
import { GO_BACKEND } from "@/lib/go-capabilities";
export function PanelPreferencesBootstrap() {
  if (GO_BACKEND) return <script dangerouslySetInnerHTML={{ __html: `(function(){try{if(localStorage.getItem("apadana-sidebar-collapsed")==="1")document.documentElement.classList.add("sidebar-collapsed");}catch(e){}})();` }} />;
  return (
    <script
      dangerouslySetInnerHTML={{
        __html: `(function(){try{var r=document.documentElement;if(window.localStorage.getItem("apadana-sidebar-collapsed")==="1")r.classList.add("sidebar-collapsed");var theme=window.localStorage.getItem("apadana-theme");var dark=theme==="dark"||((theme==="system"||!theme)&&window.matchMedia("(prefers-color-scheme: dark)").matches);var s=dark?"-dark":"-light";var fg=window.localStorage.getItem("apadana-fg"+s)||window.localStorage.getItem("apadana-nav-text"+s);var mu=window.localStorage.getItem("apadana-muted"+s);var ac=window.localStorage.getItem("apadana-accent"+s);if(fg){r.style.setProperty("--foreground",fg);r.style.setProperty("--card-foreground",fg);r.style.setProperty("--popover-foreground",fg);r.style.setProperty("--sidebar-foreground",fg);r.style.setProperty("--secondary-foreground",fg);}if(mu){r.style.setProperty("--muted-foreground",mu);r.style.setProperty("--dim",mu);}if(ac){r.style.setProperty("--accent",ac);r.style.setProperty("--primary",ac);function C(v){v/=255;return v<=.03928?v/12.92:Math.pow((v+.055)/1.055,2.4)}function L(h){var n=parseInt(h.slice(1),16);return .2126*C((n>>16)&255)+.7152*C((n>>8)&255)+.0722*C(n&255)}function R(a,b){var x=Math.max(a,b),y=Math.min(a,b);return (x+.05)/(y+.05)}var La=L(ac),fg=R(La,L("#1a2130"))>=R(La,1)?"#1a2130":"#ffffff";r.style.setProperty("--accent-foreground",fg);r.style.setProperty("--primary-foreground",fg);var tx=R(La,dark?.03:.86)>=3.2?ac:(dark?"#dce6f5":"#1a2130");r.style.setProperty("--accent-text",tx);r.style.setProperty("--ring",tx);}var ac2=window.localStorage.getItem("apadana-accent-2"+s);if(ac2){r.style.setProperty("--accent-2",ac2);}}catch(e){}})();`,
      }}
    />
  );
}

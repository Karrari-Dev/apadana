import { DEFAULT_LOCALE, STORAGE_KEY, SUB_DEFAULT_HINT_KEY, SUB_STORAGE_KEY } from "@/lib/i18n";
import { ADMIN_ROUTE_ROOTS } from "@/lib/subscription-path";


export function LocaleBootstrap() {
  const admin = Object.fromEntries([...ADMIN_ROUTE_ROOTS].map((key) => [key, 1]));
  return (
    <script
      dangerouslySetInnerHTML={{
        __html: `(function(){try{var path=(location.pathname.split("?")[0]||"/").replace(/\\/+$/,"")||"/";var subUi=window.__UI_MODE==="subscription";var prefix=(localStorage.getItem("apadana_subscription_prefix")||"sub").replace(/^\\/+|\\/+$/g,"").toLowerCase()||"sub";var admin=${JSON.stringify(admin)};var parts=path.split("/").filter(Boolean);var token=parts[1]||"";var head=(parts[0]||"").toLowerCase();var looksToken=parts.length===2&&token.length>=16&&/^[A-Za-z0-9_-]+$/.test(token)&&!admin[head]&&!admin[token.toLowerCase()]&&/^[a-z][a-z0-9_-]{2,31}$/.test(head);var isPref=!admin[prefix]&&(path==="/"+prefix||path.indexOf("/"+prefix+"/")===0);var isSub=subUi||path==="/sub"||path.indexOf("/sub/")===0||isPref||looksToken;var chosen=window.localStorage.getItem(isSub?${JSON.stringify(SUB_STORAGE_KEY)}:${JSON.stringify(STORAGE_KEY)});var locale=(chosen==="en"||chosen==="fa")?chosen:null;if(!locale&&isSub){var hint=window.localStorage.getItem(${JSON.stringify(SUB_DEFAULT_HINT_KEY)});locale=(hint==="en"||hint==="fa")?hint:null;}if(!locale)locale=${JSON.stringify(DEFAULT_LOCALE)};var d=document.documentElement;d.lang=locale;d.dir=locale==="fa"?"rtl":"ltr";}catch(e){}})();`,
      }}
    />
  );
}

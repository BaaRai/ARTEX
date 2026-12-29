import * as React from "react";

// Match Tailwind's md breakpoint even when the browser's default font size changes;
// a phone held in landscape (e.g. 780x360) is shorter than 500px and is still a
// phone, so it keeps the sheet sidebar instead of the fixed desktop one.
const MOBILE_QUERY = "(width < 48rem), (max-height: 500px)";

export function useIsMobile() {
  const [isMobile, setIsMobile] = React.useState<boolean | undefined>(undefined);

  React.useEffect(() => {
    const mql = window.matchMedia(MOBILE_QUERY);
    const onChange = () => {
      setIsMobile(mql.matches);
    };
    mql.addEventListener("change", onChange);
    onChange();
    return () => mql.removeEventListener("change", onChange);
  }, []);

  return !!isMobile;
}

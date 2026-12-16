import * as React from "react";

export function useLastData<T>(data: T | undefined): T | undefined {
  const last = React.useRef(data);
  React.useEffect(() => {
    if (data !== undefined) last.current = data;
  }, [data]);
  return data ?? last.current;
}

import * as React from "react";

export function useLastData<T>(data: T | undefined): T | undefined {
  const [last, setLast] = React.useState(data);
  if (data !== undefined && data !== last) setLast(data);
  return data ?? last;
}

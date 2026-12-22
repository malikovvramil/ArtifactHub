import { createContext } from "react";

/** Look a value up in every table. */
export const SearchEverywhere = createContext<(text: string) => void>(() => {});

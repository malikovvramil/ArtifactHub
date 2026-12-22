import { createContext } from "react";
import type { Kind } from "./api";

/** Look a value up in every table. */
export const SearchEverywhere = createContext<(text: string) => void>(() => {});

/** Open the correlation page for a file, program, user or other value. */
export const Trace = createContext<(kind: Kind, value: string) => void>(() => {});

/** Show an evidence file (or a "case:" file) inside the app. */
export const OpenFile = createContext<(path: string) => void>(() => {});

/** Send a value to the decoder tab. */
export const DecodeValue = createContext<(value: string) => void>(() => {});

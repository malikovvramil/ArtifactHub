import { createContext } from "react";
import type { Computer, Filter, Followed, Kind } from "./api";

/** Look a value up in every table. */
export const SearchEverywhere = createContext<(text: string) => void>(() => {});

/** Open the correlation page for a file, program, user or other value. */
export const Trace = createContext<(kind: Kind, value: string) => void>(() => {});

/** Show an evidence file (or a "case:" file) inside the app. */
export const OpenFile = createContext<(path: string) => void>(() => {});

/** Show one conversation of the capture from end to end. */
export const FollowStream = createContext<(what: Followed) => void>(() => {});

/** A long text to show at full size, or a PowerShell script to fetch and show. */
export type Viewed = { title: string; text: string } | { title: string; block: string; process: string; computer: string };
export const ViewText = createContext<(what: Viewed) => void>(() => {});

/** Send a value to the decoder tab. */
export const DecodeValue = createContext<(value: string) => void>(() => {});

/** Open the timeline around a moment: a UTC time as the tables give it, and how far to each side. */
export const Around = createContext<(utc: string, seconds: number) => void>(() => {});

/** The computers of the open case (two or more only when some were added), and how to switch: `then`
 *  is a view to show once that computer is open. */
export type Then = { source: string; initial: Partial<Filter> };
export const Computers = createContext<{ list: Computer[]; open: (folder: string, then?: Then) => void }>({ list: [], open: () => {} });

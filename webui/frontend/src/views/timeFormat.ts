const WEBUI_TIME_ZONE = "Asia/Shanghai";

const dateTimeFormatter = new Intl.DateTimeFormat("en-US", {
  timeZone: WEBUI_TIME_ZONE,
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
  hourCycle: "h23",
});

function dateTimeParts(date: Date) {
  const parts = dateTimeFormatter.formatToParts(date);
  const value = (type: Intl.DateTimeFormatPartTypes) =>
    parts.find((part) => part.type === type)?.value || "00";
  return {
    year: value("year"),
    month: value("month"),
    day: value("day"),
    hour: value("hour"),
    minute: value("minute"),
    second: value("second"),
  };
}

function parseDate(value: string | number | Date): Date | null {
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatWebuiTimeFromEpochSeconds(ts: number) {
  const date = parseDate(Number(ts) * 1000);
  if (!date) return String(ts);
  const parts = dateTimeParts(date);
  return `${parts.hour}:${parts.minute}:${parts.second}`;
}

export function formatWebuiDateTime(value: string | number | Date) {
  if (!value) return "";
  const date = parseDate(value);
  if (!date) return String(value);
  const parts = dateTimeParts(date);
  return `${parts.year}-${parts.month}-${parts.day} ${parts.hour}:${parts.minute}:${parts.second}`;
}

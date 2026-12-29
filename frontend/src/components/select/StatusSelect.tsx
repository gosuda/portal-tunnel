import type { JSX } from "react";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";
import type { StatusFilter } from "@/types/filters";

interface StatusSelectProps {
  status: StatusFilter;
  onStatusChange: (value: StatusFilter) => void;
  hideFiltersOnMobile?: boolean;
  className?: string;
}

export const StatusSelect = ({
  status,
  onStatusChange,
  hideFiltersOnMobile,
  className,
}: StatusSelectProps): JSX.Element => (
  <Select
    value={status}
    onValueChange={(value) => onStatusChange(value as StatusFilter)}
  >
    <SelectTrigger
      className={cn(
        "h-10 w-32.5 border-border",
        hideFiltersOnMobile && "hidden sm:flex",
        className
      )}
    >
      <SelectValue placeholder="Status" />
    </SelectTrigger>
    <SelectContent>
      <SelectItem value="all">All Status</SelectItem>
      <SelectItem value="online">Online</SelectItem>
      <SelectItem value="offline">Offline</SelectItem>
    </SelectContent>
  </Select>
);

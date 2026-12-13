import type { JSX } from "react";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";
import type { SortOption } from "@/types/filters";

interface SortbySelectProps {
  sortBy: SortOption;
  onSortByChange: (value: SortOption) => void;
  hideFiltersOnMobile?: boolean;
  className?: string;
}

export const SortbySelect = ({
  sortBy,
  onSortByChange,
  hideFiltersOnMobile,
  className,
}: SortbySelectProps): JSX.Element => (
  <Select
    value={sortBy}
    onValueChange={(value) => onSortByChange(value as SortOption)}
  >
    <SelectTrigger
      aria-label="Sort by"
      className={cn(
        "h-10 w-37.5 border-border",
        hideFiltersOnMobile && "hidden sm:flex",
        className
      )}
    >
      <SelectValue placeholder="Sort By" />
    </SelectTrigger>
    <SelectContent>
      <SelectItem value="default">Newest</SelectItem>
      <SelectItem value="name-asc">Name (A-Z)</SelectItem>
      <SelectItem value="name-desc">Name (Z-A)</SelectItem>
      <SelectItem value="updated">Recently Updated</SelectItem>
      <SelectItem value="duration">Duration (Maintained)</SelectItem>
      <SelectItem value="description">Description</SelectItem>
      <SelectItem value="tags">Tags</SelectItem>
      <SelectItem value="owner">Owner</SelectItem>
    </SelectContent>
  </Select>
);

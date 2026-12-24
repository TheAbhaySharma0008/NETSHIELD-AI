import { useState, useCallback } from 'react';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';

interface UsePaginatedQueryOptions<T> {
  queryKey: string[];
  fetchFn: (params: any) => Promise<{ items: T[]; total: number }>;
  defaultLimit?: number;
  defaultFilters?: Record<string, any>;
  enabled?: boolean;
}

export function usePaginatedQuery<T>({
  queryKey,
  fetchFn,
  defaultLimit = 50,
  defaultFilters = {},
  enabled = true,
}: UsePaginatedQueryOptions<T>) {
  const [offset, setOffset] = useState(0);
  const [limit, setLimit] = useState(defaultLimit);
  const [filters, setFilters] = useState(defaultFilters);
  const queryClient = useQueryClient();

  const query = useQuery({
    queryKey: [...queryKey, { offset, limit, filters }],
    queryFn: () => fetchFn({ offset, limit, ...filters }),
    enabled,
    staleTime: 30000,
    placeholderData: keepPreviousData,
  });

  const nextPage = useCallback(() => {
    if (query.data && query.data.items.length === limit) {
      setOffset((prev) => prev + limit);
    }
  }, [query.data, limit]);

  const prevPage = useCallback(() => {
    setOffset((prev) => Math.max(0, prev - limit));
  }, []);

  const goToPage = useCallback((page: number) => {
    setOffset((page - 1) * limit);
  }, [limit]);

  const updateFilters = useCallback((newFilters: Record<string, any>) => {
    setOffset(0);
    setFilters((prev: any) => ({ ...prev, ...newFilters }));
  }, []);

  const resetFilters = useCallback(() => {
    setOffset(0);
    setFilters(defaultFilters);
  }, [defaultFilters]);

  const refetch = useCallback(() => {
    queryClient.invalidateQueries({ queryKey: [...queryKey, { offset, limit, filters }] });
  }, [queryClient, queryKey, offset, limit, filters]);

  const totalPages = query.data ? Math.ceil(query.data.total / limit) : 0;
  const currentPage = Math.floor(offset / limit) + 1;

  return {
    ...query,
    items: query.data?.items || [],
    total: query.data?.total || 0,
    offset,
    limit,
    filters,
    currentPage,
    totalPages,
    hasNext: query.data ? offset + limit < query.data.total : false,
    hasPrev: offset > 0,
    nextPage,
    prevPage,
    goToPage,
    updateFilters,
    resetFilters,
    setLimit,
    refetch,
  };
}

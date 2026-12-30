import type { Row } from './api'
import { useFetch } from './ui'

/** Project names for global views. The API returns at most 100 per page. */
export function useProjects() {
  const projects = useFetch<Row[]>('/projects?page_size=100')
  return {
    ...projects,
    name: (id: number) => projects.data?.find((p) => p.id === id)?.name ?? `project ${id}`,
  }
}

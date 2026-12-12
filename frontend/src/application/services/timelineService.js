import apiClient from '../../infrastructure/http/apiClient'

const hashFilters = filters => {
  const input = JSON.stringify(filters)
  let first = 2166136261
  let second = 0x9e3779b9
  for (let i = 0; i < input.length; i += 1) {
    first = Math.imul(first ^ input.charCodeAt(i), 16777619)
    second = Math.imul(second ^ input.charCodeAt(i), 2246822519)
  }
  return `${(first >>> 0).toString(16).padStart(8, '0')}${(second >>> 0).toString(16).padStart(8, '0')}`
}

export default {
  filterKey: filters => hashFilters({
    dateFrom: filters.dateFrom,
    dateTo: filters.dateTo,
    agents: [...filters.agents].sort(),
    vulnerabilities: [...filters.vulnerabilities].sort()
  }),
  getSavedView: (connectionId, key) =>
    apiClient.get(`/timeline/views/${connectionId}/${key}`),
  saveView: async (connectionId, key, payload) => {
    const json = JSON.stringify({ payload })
    if (typeof CompressionStream === 'undefined') {
      return apiClient.put(`/timeline/views/${connectionId}/${key}`, { payload })
    }
    const compressedStream = new Blob([json]).stream().pipeThrough(new CompressionStream('gzip'))
    const compressedBody = await new Response(compressedStream).blob()
    return apiClient.put(`/timeline/views/${connectionId}/${key}`, compressedBody, {
      headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' }
    })
  }
}

export interface PortStatus {
    port: number;
    status: 'open' | 'closed';
}

export const mockPortData: PortStatus[] = [
    { port: 80, status: 'open' },
    { port: 443, status: 'open' },
    { port: 22, status: 'closed' },
    { port: 21, status: 'closed' },
    { port: 3306, status: 'open' },
    { port: 5432, status: 'closed' },
    { port: 27017, status: 'open' },
    { port: 6379, status: 'open' },
    { port: 9200, status: 'closed' },
    { port: 1521, status: 'closed' },
];

export const paginatePorts = (ports: PortStatus[], page: number, perPage: number): PortStatus[] => {
    const start = (page - 1) * perPage;
    return ports.slice(start, start + perPage);
};

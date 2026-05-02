"use client"

import { useState, useEffect } from 'react'
import { Card, CardContent } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { ScrollArea } from "@/components/ui/scroll-area"
import { Loader2, ChevronLeft, ChevronRight } from 'lucide-react'
import cx from 'classnames'

export interface PortStatus {
    port: number
    status: 'open' | 'closed'
    responseTime?: string
    reason?: string
}

interface PortStatusCheckerProps {
    ports: PortStatus[]
    isLoading: boolean
}

export default function PortStatusChecker({ ports, isLoading }: PortStatusCheckerProps) {
    const [currentPage, setCurrentPage] = useState(1)
    const [isMobile, setIsMobile] = useState(false)
    const portsPerPage = isMobile ? 4 : 5

    const totalPages = Math.ceil(ports.length / portsPerPage)
    const paginatedPorts = ports.slice((currentPage - 1) * portsPerPage, currentPage * portsPerPage)

    useEffect(() => {
        const handleResize = () => {
            setIsMobile(window.innerWidth < 768)
        }

        handleResize()
        window.addEventListener('resize', handleResize)

        return () => window.removeEventListener('resize', handleResize)
    }, [])

    useEffect(() => {
        setCurrentPage(1)
    }, [ports])

    return (
        <div className="">
            <Card className={cx(
                'flex flex-col gap-4 rounded-2xl p-4 skeleton-bg bg-white',
            )}>
                <CardContent className="p-0">
                    <div className="flex flex-row justify-between items-center mb-4">
                        <div className="text-2xl font-medium text-black">Port Status</div>
                    </div>
                    {ports.length === 0 && !isLoading && (
                        <div className="text-center text-black py-4">
                            No port data available. Click &#34;Check Ports&#34; to start.
                        </div>
                    )}
                    <ScrollArea className="h-[370px] rounded-md border-0 p-0">
                        <div className="flex flex-col gap-4">
                            {paginatedPorts.map((port) => (
                                <PortStatusItem key={port.port} port={port} />
                            ))}
                        </div>
                    </ScrollArea>
                    {ports.length > 0 && (
                        <div className="flex items-center justify-between mt-4">
                            <Button
                                variant="outline"
                                size="icon"
                                onClick={() => setCurrentPage((prev) => Math.max(prev - 1, 1))}
                                disabled={currentPage === 1}
                                className="text-black border-blue-50"
                            >
                                <ChevronLeft className="h-4 w-4 text-black" />
                            </Button>
                            <span className="text-sm text-black">
                                Page {currentPage} of {totalPages}
                            </span>
                            <Button
                                variant="outline"
                                size="icon"
                                onClick={() => setCurrentPage((prev) => Math.min(prev + 1, totalPages))}
                                disabled={currentPage === totalPages}
                                className="text-black border-blue-50"
                            >
                                <ChevronRight className="h-4 w-4 text-black" />
                            </Button>
                        </div>
                    )}
                </CardContent>
            </Card>
        </div>
    )
}

function PortStatusItem({ port }: { port: PortStatus }) {
    return (
        <Card className="flex items-center justify-between p-4 text-black">
            <span className="font-medium">Port {port.port}</span>
            <div className="flex items-center">
                <span className={cx(
                    'px-2 py-1 rounded-full text-xs font-semibold mr-2',
                    {
                        'bg-green-400 text-green-800': port.status === 'open',
                        'bg-red-400 text-red-800': port.status === 'closed',
                    }
                )}>
                    {port.status}
                </span>
                {port.status === 'open' && port.responseTime && (
                    <span className="text-xs">{port.responseTime}</span>
                )}
                {port.status === 'closed' && port.reason && (
                    <span className="text-xs">{port.reason}</span>
                )}
            </div>
        </Card>
    )
}


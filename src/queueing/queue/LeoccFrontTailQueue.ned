// SPDX-License-Identifier: LGPL-3.0-or-later
package leocc.queueing.queue;

// Preserve LeoCC's priority ping queue; drop the oldest queued TCP packet.
simple LeoccFrontTailQueue extends LeoccQueue
{
    parameters:
        @class("inet::queueing::LeoccQueue");
        dropperClass = default("inet::queueing::PacketAtCollectionBeginDropper");
}

# Copyright (c) 2020-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test indices in conjunction with prune."""

import concurrent.futures
import os
from pathlib import Path

from test_framework.messages import CBlockHeader
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)


class FeatureIndexPruneTest(BitcoinTestFramework):
    extended = True

    num_nodes = 4
    extra_args = [
        ["-fastprune", "-prune=1", "-blockfilterindex=1", "-noparkdeepreorg"],
        ["-fastprune", "-prune=1", "-coinstatsindex=1", "-noparkdeepreorg"],
        [
            "-fastprune",
            "-prune=1",
            "-blockfilterindex=1",
            "-coinstatsindex=1",
            "-noparkdeepreorg",
        ],
        ["-noparkdeepreorg"],
    ]

    # No P2P connection, so that linear_sync works
    topology = "none"

    def linear_sync(self, node_from, *, height_from=None):
        # Linear sync over RPC, because P2P sync may not be linear.
        # This test assumes blocks are received and saved to disk in order so
        # that prune heights are deterministic.
        to_height = node_from.getblockcount()
        if height_from is None:
            height_from = min([n.getblockcount() for n in self.nodes]) + 1
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.num_nodes
        ) as rpc_threads:
            for i in range(height_from, to_height + 1):
                b = node_from.getblock(blockhash=node_from.getblockhash(i), verbosity=0)
                list(rpc_threads.map(lambda n: n.submitblock(b), self.nodes))

    def generate(self, node, num_blocks, sync_fun=None):
        return super().generate(
            node, num_blocks, sync_fun=sync_fun or (lambda: self.linear_sync(node))
        )

    def sync_index(self, height):
        expected_filter = {
            "basic block filter index": {"synced": True, "best_block_height": height},
        }
        self.wait_until(lambda: self.nodes[0].getindexinfo() == expected_filter)

        expected_stats = {
            "coinstatsindex": {"synced": True, "best_block_height": height}
        }
        self.wait_until(
            lambda: self.nodes[1].getindexinfo() == expected_stats, timeout=150
        )

        expected = {**expected_filter, **expected_stats}
        self.wait_until(lambda: self.nodes[2].getindexinfo() == expected)

    def restart_without_indices(self):
        for i in range(3):
            self.restart_node(i, extra_args=["-fastprune", "-prune=1"])

    def block_files(self, node):
        return sorted((Path(node.datadir) / self.chain / "blocks").glob("blk*.dat"))

    def detect_block_record_format(self, node):
        genesis = bytes.fromhex(node.getblock(node.getblockhash(0), 0))
        with self.block_files(node)[0].open("rb") as block_file:
            first_record = block_file.read(12 + len(genesis))
        self.block_file_magic = first_record[:4]
        # Match the whole genesis payload because its first bytes may be zero.
        widths = [
            width for width in (4, 8)
            if int.from_bytes(first_record[4:4 + width], "little") == len(genesis)
            and first_record[4 + width:4 + width + len(genesis)] == genesis
        ]
        assert len(widths) == 1, "Unrecognized genesis disk frame"
        self.block_file_length_width = widths[0]

    def block_file_ranges(self, node):
        ranges = {}
        for path in self.block_files(node):
            heights = []
            with path.open("rb") as block_file:
                file_size = os.fstat(block_file.fileno()).st_size
                while magic := block_file.read(4):
                    if magic == bytes(4):  # End of records in a preallocated file.
                        assert not any(block_file.read()), path
                        break
                    assert_equal(magic, self.block_file_magic)
                    length = block_file.read(self.block_file_length_width)
                    assert_equal(len(length), self.block_file_length_width)
                    size = int.from_bytes(length, "little")
                    next_record = block_file.tell() + size
                    assert next_record <= file_size, path
                    header = CBlockHeader()
                    header.deserialize(block_file)
                    assert block_file.tell() <= next_record, path
                    assert_equal(header.nSize, size)
                    heights.append(header.nHeight)
                    block_file.seek(next_record)
            assert heights, path
            assert_equal(heights, list(range(heights[0], heights[-1] + 1)))
            ranges[path] = (heights[0], heights[-1])
        ordered = list(ranges.values())
        for (_, last), (first, _) in zip(ordered, ordered[1:]):
            assert_equal(last + 1, first)
        assert ordered
        assert_equal(ordered[-1][1], node.getblockcount())
        return ranges

    def prune(self, node, request_height, *, earliest_retained=None, above=None):
        ranges = self.block_file_ranges(node)
        # Manual height pruning still keeps the last 288 blocks.
        limit = min(request_height, node.getblockcount() - 288)
        removed = {path for path, (_, last) in ranges.items() if last <= limit}
        retained = [path for path in ranges if path not in removed]
        assert removed and retained
        expected_height = max(ranges[path][1] for path in removed)
        assert_equal(ranges[retained[0]][0], expected_height + 1)
        if earliest_retained is not None:
            assert_equal(expected_height + 1, earliest_retained)
        if above is not None:
            assert_greater_than(expected_height, above)
        assert_equal(node.pruneblockchain(request_height), expected_height)
        assert_equal(self.block_files(node), retained)

    def advance_indices_to_next_file(self):
        node = self.nodes[0]
        last_file = self.block_files(node)[-1]
        for height in range(node.getblockcount() + 1, 1001):
            self.generate(node, 1)
            if self.block_files(node)[-1] != last_file:
                self.sync_index(height=height)
                for indexed_node in self.nodes[:3]:
                    last_range = list(self.block_file_ranges(indexed_node).values())[-1]
                    assert_equal(last_range[0], height)
                return height
        raise AssertionError("No block-file rollover before the next pruning cutoff")

    def run_test(self):
        filter_nodes = [self.nodes[0], self.nodes[2]]
        stats_nodes = [self.nodes[1], self.nodes[2]]

        self.log.info(
            "check if we can access blockfilters and coinstats when pruning is enabled but no blocks are actually pruned"
        )
        self.sync_index(height=200)
        tip = self.nodes[0].getbestblockhash()
        for node in filter_nodes:
            assert_greater_than(len(node.getblockfilter(tip)["filter"]), 0)
        for node in stats_nodes:
            assert node.gettxoutsetinfo(hash_type="muhash", hash_or_height=tip)[
                "muhash"
            ]

        self.generate(self.nodes[0], 500)
        self.sync_index(height=700)
        self.detect_block_record_format(self.nodes[0])

        self.log.info("prune some blocks")
        for node in self.nodes[:2]:
            with node.assert_debug_log(["limited pruning to height 689"]):
                self.prune(node, 400)

        self.log.info(
            "check if we can access the tips blockfilter and coinstats when we have pruned some blocks"
        )
        tip = self.nodes[0].getbestblockhash()
        for node in filter_nodes:
            assert_greater_than(len(node.getblockfilter(tip)["filter"]), 0)
        for node in stats_nodes:
            assert node.gettxoutsetinfo(hash_type="muhash", hash_or_height=tip)[
                "muhash"
            ]

        self.log.info(
            "check if we can access the blockfilter and coinstats of a pruned block"
        )
        height_hash = self.nodes[0].getblockhash(2)
        for node in filter_nodes:
            assert_greater_than(len(node.getblockfilter(height_hash)["filter"]), 0)
        for node in stats_nodes:
            assert node.gettxoutsetinfo(hash_type="muhash", hash_or_height=height_hash)[
                "muhash"
            ]

        # Keep the file containing the persisted index cursor at the next prune.
        cursor_height = self.advance_indices_to_next_file()

        self.restart_without_indices()

        self.log.info("make sure trying to access the indices throws errors")
        for node in filter_nodes:
            msg = "Index is not enabled for filtertype basic"
            assert_raises_rpc_error(-1, msg, node.getblockfilter, height_hash)
        for node in stats_nodes:
            msg = "Querying specific block heights requires coinstatsindex"
            assert_raises_rpc_error(
                -8, msg, node.gettxoutsetinfo, "muhash", height_hash
            )

        # Advance to height 1500 with the indices disabled.
        self.generate(self.nodes[0], 1500 - cursor_height)

        self.log.info(
            "prune up to the block before the indices' best blocks while the indices are disabled"
        )
        for i in range(3):
            self.prune(self.nodes[i], 1000, earliest_retained=cursor_height)
            # Restart the nodes again with the indices activated
            self.restart_node(i, extra_args=self.extra_args[i])

        self.log.info(
            "make sure that we can continue with the partially synced indices after having pruned up to the index height"
        )
        self.sync_index(height=1500)

        self.log.info(
            "prune further than the indices best blocks while the indices are disabled"
        )
        self.restart_without_indices()
        self.generate(self.nodes[0], 1000)

        for i in range(3):
            self.prune(self.nodes[i], 2000, above=1500)
            self.stop_node(i)

        self.log.info(
            "make sure we get an init error when starting the nodes again with the indices"
        )
        filter_msg = "Error: basic block filter index best block of the index goes beyond pruned data. Please disable the index or reindex (which will download the whole blockchain again)"
        stats_msg = "Error: coinstatsindex best block of the index goes beyond pruned data. Please disable the index or reindex (which will download the whole blockchain again)"
        end_msg = f"{os.linesep}Error: Failed to start indexes, shutting down.."
        for i, msg in enumerate([filter_msg, stats_msg, filter_msg]):
            self.nodes[i].assert_start_raises_init_error(
                extra_args=self.extra_args[i], expected_msg=msg + end_msg
            )

        self.log.info(
            "make sure the nodes start again with the indices and an additional -reindex arg"
        )
        for i in range(3):
            restart_args = self.extra_args[i] + ["-reindex"]
            self.restart_node(i, extra_args=restart_args)

        self.linear_sync(self.nodes[3])
        self.sync_index(height=2500)

        for node in self.nodes[:2]:
            with node.assert_debug_log(["limited pruning to height 2489"]):
                self.prune(node, 2500)

        self.log.info(
            "ensure that prune locks don't prevent indices from failing in a reorg scenario"
        )
        with self.nodes[0].assert_debug_log(
            ["basic block filter index prune lock moved back to 2480"]
        ):
            self.nodes[3].invalidateblock(self.nodes[0].getblockhash(2480))
            self.generate(
                self.nodes[3],
                30,
                sync_fun=lambda: self.linear_sync(self.nodes[3], height_from=2480),
            )


if __name__ == "__main__":
    FeatureIndexPruneTest().main()

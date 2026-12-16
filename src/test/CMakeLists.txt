# Copyright (c) 2018 The Bitcoin developers

project(bitcoin-test)

# Process json files.
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/data")

function(gen_json_header NAME)
	set(HEADERS "")
	foreach(f ${ARGN})
		set(h "${CMAKE_CURRENT_BINARY_DIR}/${f}.h")

		# Get the proper name for the test variable.
		get_filename_component(TEST_NAME ${f} NAME_WE)
		add_custom_command(OUTPUT ${h}
			COMMAND
				"${Python_EXECUTABLE}"
				"${CMAKE_CURRENT_SOURCE_DIR}/data/generate_header.py"
				"${TEST_NAME}"
				"${CMAKE_CURRENT_SOURCE_DIR}/${f}" > ${h}
			MAIN_DEPENDENCY ${f}
			DEPENDS
				"data/generate_header.py"
			VERBATIM
		)
		list(APPEND HEADERS ${h})
	endforeach(f)
	set(${NAME} "${HEADERS}" PARENT_SCOPE)
endfunction()

gen_json_header(JSON_HEADERS
	data/base58_encode_decode.json
	data/block_size_vectors.json
	data/blockfilters.json
	data/bls12_381_vectors.json
	data/bls_opcode_vectors.json
	data/checkmultisig_vectors.json
	data/fee_vectors.json
	data/header_history_vectors.json
	data/key_io_valid.json
	data/key_io_invalid.json
	data/lotus_v2_address.json
	data/intcode_valid.json
	data/intcode_invalid.json
	data/script_tests.json
	data/sighash.json
	data/tx_invalid.json
	data/tx_valid.json
	data/utxo_tree_reference.json
	data/v2_legacy_bridge.json
)

include(TestSuite)
create_test_suite(bitcoin)
add_dependencies(check check-bitcoin)

# An utility library for bitcoin related test suites.
add_library(testutil OBJECT
	util/admission.cpp
	util/blockfilter.cpp
	util/blockindex.cpp
	util/coins.cpp
	util/logging.cpp
	util/mining.cpp
	util/net.cpp
	util/random.cpp
	util/setup_common.cpp
	util/str.cpp
	util/transaction_utils.cpp
	util/txmempool.cpp
	util/validation.cpp
	util/wallet.cpp
)

target_link_libraries(testutil server)

if(BUILD_WALLET)
	set(BITCOIN_WALLET_TEST_FIXTURE
		../wallet/test/init_test_fixture.cpp
		../wallet/test/wallet_test_fixture.cpp
	)
	set(BITCOIN_WALLET_TESTS
		../wallet/test/db_tests.cpp
		../wallet/test/coinselector_tests.cpp
		../wallet/test/init_tests.cpp
		../wallet/test/ismine_tests.cpp
		../wallet/test/psbt_wallet_tests.cpp
		../wallet/test/scriptpubkeyman_tests.cpp
		../wallet/test/wallet_tests.cpp
		../wallet/test/walletdb_tests.cpp
		../wallet/test/wallet_crypto_tests.cpp
	)
endif()

if(ENABLE_WEBTRANSPORT)
	set(BITCOIN_WEBTRANSPORT_TESTS
		net_quic_tests.cpp
		quic_peer_sock_tests.cpp
	)
endif()

function(gen_asmap_headers HEADERS_VAR)
	foreach(INPUT_FILE ${ARGN})
		set(OUTPUT_FILE "${CMAKE_CURRENT_BINARY_DIR}/${INPUT_FILE}.h")

		add_custom_command(
			OUTPUT "${OUTPUT_FILE}"
			COMMENT "Generate ASMAP header from ${INPUT_FILE}"
			COMMAND
				"${Python_EXECUTABLE}"
				"${CMAKE_CURRENT_SOURCE_DIR}/data/generate_asmap.py"
				"${CMAKE_CURRENT_SOURCE_DIR}/${INPUT_FILE}"
				"${OUTPUT_FILE}"
			MAIN_DEPENDENCY "${INPUT_FILE}"
			DEPENDS
				"data/generate_header.py"
			VERBATIM
		)
		list(APPEND ${HEADERS_VAR} "${OUTPUT_FILE}")
	endforeach()
	set(${HEADERS_VAR} ${${HEADERS_VAR}} PARENT_SCOPE)
endfunction()

gen_asmap_headers(ASMAP_HEADERS
	data/asmap.raw
)

if(ENABLE_HTTP2)
	set(BITCOIN_HTTP2_TESTS
		http2_tests.cpp
	)
endif()

# Native host adapter tests cover the node integration.
if(BUILD_CHRONIK)
	set(BITCOIN_CHRONIK_TESTS
		chronik_native_abc_tests.cpp
		chronik_native_blockreader_tests.cpp
	)
	# Lotus V2 service host input (builds with the MDBX backend).
	if(CHRONIK_NATIVE_MDBX)
		list(APPEND BITCOIN_CHRONIK_TESTS chronik_native_abc_v2_tests.cpp)
	endif()
endif()

# These tests need a 128-bit integer oracle; skip when __int128 is unavailable.
if(HAVE___INT128)
	set(BITCOIN_INT128_TESTS
		intmath_tests.cpp
		scriptnum_63bit_tests.cpp
	)
endif()

add_boost_unit_tests_to_suite(bitcoin test_bitcoin
	fixture.cpp
	jsonutil.cpp
	scriptflags.cpp
	sigutil.cpp

	${ASMAP_HEADERS}

	# Tests generated from JSON
	${JSON_HEADERS}

	# Wallet test fixture
	${BITCOIN_WALLET_TEST_FIXTURE}

	TESTS
		activation_tests.cpp
		addrman_tests.cpp
		rpc_snapshot_read_tests.cpp
		allocator_tests.cpp
		amount_tests.cpp
		arith_uint256_tests.cpp
		banman_tests.cpp
		base32_tests.cpp
		base58_tests.cpp
		base64_tests.cpp
		bip32_tests.cpp
		bitmanip_tests.cpp
		blockchain_tests.cpp
		block_size_limit_tests.cpp
		blockcheck_tests.cpp
		blockprefetch_tests.cpp
		blockencodings_tests.cpp
		rpc_snapshot_mining_tests.cpp
		blockfilter_tests.cpp
		blockfilter_index_tests.cpp
		blockindex_tests.cpp
		blockmanager_tests.cpp
		v2_candidate_state_tests.cpp
		v2_coin_rent_tests.cpp
		v2_fee_definition_tests.cpp
		v2_coinbase_pipeline_tests.cpp
		v2_state_transition_tests.cpp
		blockstatus_tests.cpp
		blockstorage_tests.cpp
		bloom_tests.cpp
		bls12_381_tests.cpp
		bswap_tests.cpp
		cashaddr_tests.cpp
		cashaddrenc_tests.cpp
		chainstate_write_tests.cpp
		checkdatasig_tests.cpp
		checkpoints_tests.cpp
		lotus_v2_address_tests.cpp
		vm_checkmultisig_tests.cpp
		lotus_v2_genesis_tests.cpp
		lotus_v2_header_history_tests.cpp
		checkqueue_tests.cpp
		coin_legacy_bit_tests.cpp
		coins_tests.cpp
		tx_verify_bridge_tests.cpp
		v2_legacy_bridge_tests.cpp
		rpc_batch_snapshot_tests.cpp
        # Native header-bound SnapSync replaces eCash's StateAnchor API here.
        # Retain shared storage tests plus the actual native node bridge;
        # fast_sync_shard_tests covers native proof/disk/reverse primitives.
		native_state_sync_tests.cpp
		ecash_state_sync_tests.cpp
		coinscachepair_tests.cpp
		coinstatsindex_tests.cpp
		compilerbug_tests.cpp
		compress_tests.cpp
		config_tests.cpp
		core_io_tests.cpp
		crypto_tests.cpp
		cuckoocache_tests.cpp
		dbwrapper_tests.cpp
		denialofservice_tests.cpp
		descriptor_tests.cpp
		dnsseeds_tests.cpp
		dstencode_tests.cpp
		fast_sync_shard_tests.cpp
		utxo_serving_tests.cpp
		feefrac_tests.cpp
		feerate_tests.cpp
		flatfile_tests.cpp
		fs_tests.cpp
		getarg_tests.cpp
		hash_tests.cpp
		hasher_tests.cpp
		headers_sync_chainwork_tests.cpp
		httpserver_tests.cpp
		indexed_fee_tests.cpp
		lotus_v2_static_cost_bound_tests.cpp
		interfaces_tests.cpp
		inv_tests.cpp
		key_io_tests.cpp
		key_tests.cpp
		lcg_tests.cpp
		logging_event_tests.cpp
		logging_tests.cpp
		lotus_tagged_hash_tests.cpp
		lotus_v2_tests.cpp
		mempool_admission_tests.cpp
		mempool_overlay_tests.cpp
		mempool_policy_tests.cpp
		mempool_tests.cpp
		native_batch_admission_tests.cpp
		native_coin_provenance_tests.cpp
		merkle_tests.cpp
		metrics_tests.cpp
		merkleblock_tests.cpp
		miner_tests.cpp
		mining_pool_tests.cpp
		money_range_tests.cpp
		monolith_opcodes_tests.cpp
		multisig_tests.cpp
		net_peer_eviction_tests.cpp
		native_multisig_tests.cpp
		net_tests.cpp
		net_websocket_tests.cpp
		net_webtransport_tests.cpp
		netbase_tests.cpp
		netsize_gossip_tests.cpp
		netsize_tests.cpp
		op_reversebytes_tests.cpp
		orphanage_tests.cpp
		outside_mempool_tests.cpp
		pcp_tests.cpp
		pmt_tests.cpp
		policy_fee_tests.cpp
		policyestimator_tests.cpp
		pool_tests.cpp
		prevector_tests.cpp
		proxy_protocol_tests.cpp
		radix_tests.cpp
		random_tests.cpp
		rest_tests.cpp
		walletpwa_tests.cpp
		rcu_tests.cpp
		read_inputs_bench_tests.cpp
		read_inputs_tests.cpp
		relative_lock_tests.cpp
		result_tests.cpp
		reverselock_tests.cpp
		rpc_tests.cpp
		snapshot_rcu_tests.cpp
		rpc_async_waiter_tests.cpp
		rpc_coroutine_pool_tests.cpp
		rpc_server_tests.cpp
		rtt_tests.cpp
		rwcollection_tests.cpp
		sanity_tests.cpp
		scheduler_tests.cpp
		schnorr_tests.cpp
		script_bitfield_tests.cpp
		script_p2sh_tests.cpp
		script_standard_tests.cpp
		script_tests.cpp
		scriptnum_tests.cpp
		scriptinterpreter_tests.cpp
		serialize_tests.cpp
		serialize_intcode_tests.cpp
		settings_tests.cpp
		set_reconciliation_tests.cpp
		shortidprocessor_tests.cpp
		sigcache_tests.cpp
		sigcache_sharding_tests.cpp
		schnorr_batch_api_tests.cpp
		utxo_fast_filter_tests.cpp
		sigencoding_tests.cpp
		sighash_tests.cpp
		sighashtype_tests.cpp
		sigcheckcount_tests.cpp
		skiplist_tests.cpp
		sock_tests.cpp
		sockwakeup_tests.cpp
		streams_tests.cpp
		sync_tests.cpp
		timedata_tests.cpp
		torcontrol_tests.cpp
		transaction_tests.cpp
		v2_finality_tests.cpp
		t1_baseline_tests.cpp
		translation_tests.cpp
		txdownload_tests.cpp
		txindex_tests.cpp
		txadmission_queue_tests.cpp
		txpackage_tests.cpp
		txpool_tests.cpp
		relay_inventory_queue_tests.cpp
		txrelay_tests.cpp
		txrequest_tests.cpp
		txvalidation_tests.cpp
		txvalidationcache_tests.cpp
		uint256_tests.cpp
		undo_tests.cpp
		util_tests.cpp
		utxo_tree_reference_tests.cpp
		utxo_tree_cache_tests.cpp
		utxo_tree_flush_tests.cpp
		utxo_tree_store_tests.cpp
		util_threadnames_tests.cpp
		tx_merklix_tests.cpp
		validation_block_tests.cpp
		validation_chainstate_tests.cpp
		validation_chainstatemanager_tests.cpp
		validation_flush_tests.cpp
		validation_tests.cpp
		validationinterface_tests.cpp
		v2_deferred_block_tests.cpp
		v2_protocol_handler_tests.cpp
		blockindex_comparator_tests.cpp

		# RPC Tests
		../rpc/test/server_tests.cpp

		# Wallet tests
		${BITCOIN_WALLET_TESTS}

		# Chronik tests
		${BITCOIN_CHRONIK_TESTS}

		# Tests requiring __int128
		${BITCOIN_INT128_TESTS}

		# HTTP/2 tests
		${BITCOIN_HTTP2_TESTS}
		# P2P over WebTransport (QUIC) tests
		${BITCOIN_WEBTRANSPORT_TESTS}
)

function(add_boost_test_runners_with_upgrade_activated SUITE EXECUTABLE)
	set(SUITE_UPGRADE_ACTIVATED "${SUITE}-upgrade-activated")
	get_target_from_suite(${SUITE_UPGRADE_ACTIVATED} TARGET_UPGRADE_ACTIVATED)

	if(NOT TARGET ${TARGET_UPGRADE_ACTIVATED})
		create_test_suite_with_parent_targets(
			${SUITE_UPGRADE_ACTIVATED}
			check-upgrade-activated
			check-upgrade-activated-extended
		)
		add_dependencies(${TARGET_UPGRADE_ACTIVATED} ${EXECUTABLE})
	endif()

	get_target_from_suite(${SUITE} SUITE_TARGET)
	get_target_property(BOOST_TESTS ${SUITE_TARGET} UNIT_TESTS)

	get_target_from_suite(${SUITE_UPGRADE_ACTIVATED} SUITE_UPGRADE_ACTIVATED_TARGET)

	set(HRF_LOGGER "HRF,test_suite")

	foreach(_test_name ${BOOST_TESTS})
		if(ENABLE_JUNIT_REPORT)
			set(JUNIT_LOGGER ":JUNIT,message,${SUITE_UPGRADE_ACTIVATED}-${_test_name}.xml")
		endif()

		add_test_runner(
			${SUITE_UPGRADE_ACTIVATED}
			"${_test_name}"
			${EXECUTABLE}
			JUNIT
			"--run_test=${_test_name}"
			"--logger=${HRF_LOGGER}${JUNIT_LOGGER}"
			"--catch_system_errors=no"
			--
			"-printtoconsole=1"
			"-testsuitename=Bitcoin ABC unit tests with next upgrade activated"
		)
	endforeach()
endfunction()

add_boost_test_runners_with_upgrade_activated(bitcoin test_bitcoin)

target_link_libraries(test_bitcoin rpcclient testutil)
if(ENABLE_SNOWSTORM)
	target_sources(test_bitcoin PRIVATE snowstorm_holding_tests.cpp snowstorm_host_tests.cpp snowstorm_host_order_tests.cpp)
endif()
if(BUILD_CHRONIK)
	target_link_libraries(test_bitcoin chronik_native_host_abc)
endif()
if(TARGET bitcoinconsensus-shared)
	target_link_libraries(test_bitcoin bitcoinconsensus-shared)
else()
	target_link_libraries(test_bitcoin bitcoinconsensus)
endif()

add_subdirectory(fuzz)



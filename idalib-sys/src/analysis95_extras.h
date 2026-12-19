#pragma once

// IDA 9.5 analysis APIs: the name/type indexer, the register value tracker,
// and synthetic strings (strings the code builds that no byte scan finds).

#include "pro.h"
#include "ua.hpp"
#include "indexer.hpp"
#include "regfinder.hpp"
#include "strlist.hpp"

#include <cstdint>
#include <memory>
#include <string>

#include "cxx.h"

#ifndef CXXBRIDGE1_STRUCT_indexer_hit_t
#define CXXBRIDGE1_STRUCT_indexer_hit_t
struct indexer_hit_t final {
  ::rust::String name;
  ::std::uint64_t ea;            // BADADDR for local types
  ::std::int32_t score;          // percent
  ::std::int32_t kind;           // builtin_idxes_t sub-index that matched
  ::std::int32_t ltype_ordinal;  // local type ordinal, 0 if not a type

  using IsRelocatable = ::std::true_type;
};
#endif // CXXBRIDGE1_STRUCT_indexer_hit_t

#ifndef CXXBRIDGE1_STRUCT_reg_value_t
#define CXXBRIDGE1_STRUCT_reg_value_t
struct reg_value_t final {
  ::std::uint64_t value;
  ::std::uint64_t def_ea;        // defining instruction (see regfinder.hpp)
  ::std::uint32_t flags;         // reg_value_def_t flags

  using IsRelocatable = ::std::true_type;
};
#endif // CXXBRIDGE1_STRUCT_reg_value_t

#ifndef CXXBRIDGE1_STRUCT_synth_string_info_t
#define CXXBRIDGE1_STRUCT_synth_string_info_t
struct synth_string_info_t final {
  ::std::uint64_t ea;
  ::rust::String text;
  ::std::uint8_t provider;       // SYNTHSTR_PROVIDER_*
  ::rust::Vec<::std::uint64_t> uses;
  ::rust::Vec<::std::uint64_t> parts;

  using IsRelocatable = ::std::true_type;
};
#endif // CXXBRIDGE1_STRUCT_synth_string_info_t

// ---------------------------------------------------------------------------
// Indexer
// ---------------------------------------------------------------------------

bool idalib_indexer_enabled() { return indexer_is_enabled(); }

// SUBINDEX 0 searches every sub-index. Returns false if the indexer is not
// enabled for the current database.
bool idalib_indexer_search(
    rust::Str query,
    bool fuzzy,
    std::int32_t subindex,
    std::int32_t max_results,
    std::int32_t min_score,
    rust::Vec<indexer_hit_t> &out) {
  if (!indexer_is_enabled()) {
    return false;
  }
  match_config_t config;
  config.mode = fuzzy ? match_mode_t::FUZZY : match_mode_t::STR_MATCH;
  config.score_cutoff = min_score;
  config.max_results = max_results > 0 ? max_results : 500;

  qstring text(query.data(), query.size());
  std::unique_ptr<search_result_data_t> results(
      subindex > 0
          ? indexer_match(subindex_typeid_t(subindex), text, config)
          : indexer_match_all(text, config));
  if (!results) {
    return false;
  }
  for (size_t i = 0; i < results->size(); ++i) {
    out.push_back(indexer_hit_t{
        rust::String::lossy(results->get_name_str(i).c_str()),
        static_cast<std::uint64_t>(results->get_ea(i)),
        results->get_score(i),
        static_cast<std::int32_t>(results->get_subindex(i)),
        results->get_ltype_ordinal(i),
    });
  }
  return true;
}

// ---------------------------------------------------------------------------
// Register value tracker
// ---------------------------------------------------------------------------

static const char *idalib_reg_value_state(const reg_value_info_t &v) {
  if (v.is_num()) return "number";
  if (v.is_spd()) return "stack_delta";
  if (v.is_numloop()) return "loop_counter";
  if (v.is_dead_end()) return "dead_end";
  if (v.aborted()) return "aborted";
  if (v.is_badinsn()) return "bad_instruction";
  if (v.is_unkinsn()) return "unknown_instruction_result";
  if (v.is_unkfunc()) return "from_function_start";
  if (v.is_unkloop()) return "changed_in_loop";
  if (v.is_unkmult()) return "incompatible_values";
  if (v.is_unkxref()) return "too_many_xrefs";
  if (v.is_unkvals()) return "too_many_values";
  return "undefined";
}

static void idalib_fill_reg_value(
    const reg_value_info_t &rvi,
    rust::String &state,
    rust::String &desc,
    std::int32_t &stride,
    rust::Vec<reg_value_t> &out) {
  state = rust::String(idalib_reg_value_state(rvi));
  desc = rust::String::lossy(rvi.dstr().c_str());
  stride = rvi.is_numloop() ? rvi.get_stride() : 0;
  for (auto p = rvi.vals_begin(); p != rvi.vals_end(); ++p) {
    out.push_back(reg_value_t{
        static_cast<std::uint64_t>(p->val),
        static_cast<std::uint64_t>(p->def_ea),
        static_cast<std::uint32_t>(p->flags),
    });
  }
}

// Value of register REGNAME just before the instruction at EA.
// Returns false if the processor has no register tracker or the name is unknown.
bool idalib_find_reg_value(
    std::uint64_t ea,
    rust::Str regname,
    std::int32_t max_depth,
    rust::String &state,
    rust::String &desc,
    std::int32_t &stride,
    rust::Vec<reg_value_t> &out) {
  std::string name(regname.data(), regname.size());
  reg_value_info_t rvi;
  if (!find_regname_value_info(&rvi, static_cast<ea_t>(ea), name.c_str(), max_depth)) {
    return false;
  }
  idalib_fill_reg_value(rvi, state, desc, stride, out);
  return true;
}

// Value of operand OPNUM (0-based) of the instruction at EA.
// Works for register and stack-variable operands.
bool idalib_find_op_value(
    std::uint64_t ea,
    std::int32_t opnum,
    std::int32_t max_depth,
    rust::String &state,
    rust::String &desc,
    std::int32_t &stride,
    rust::Vec<reg_value_t> &out) {
  insn_t insn;
  if (decode_insn(&insn, static_cast<ea_t>(ea)) <= 0) {
    return false;
  }
  if (opnum < 0 || opnum >= UA_MAXOP || insn.ops[opnum].type == o_void) {
    return false;
  }
  reg_value_info_t rvi;
  if (!find_op_value_info(&rvi, insn, insn.ops[opnum], max_depth)) {
    return false;
  }
  idalib_fill_reg_value(rvi, state, desc, stride, out);
  return true;
}

// ---------------------------------------------------------------------------
// Synthetic strings
// ---------------------------------------------------------------------------

static void idalib_push_synth_strings(
    const synth_strings_t &strings,
    rust::Vec<synth_string_info_t> &out) {
  for (const auto &s : strings) {
    synth_string_info_t item{
        static_cast<std::uint64_t>(s.ea),
        rust::String::lossy(s.text.c_str()),
        s.provider,
        rust::Vec<std::uint64_t>(),
        rust::Vec<std::uint64_t>(),
    };
    for (ea_t ea : s.uses) item.uses.push_back(static_cast<std::uint64_t>(ea));
    for (ea_t ea : s.parts) item.parts.push_back(static_cast<std::uint64_t>(ea));
    out.push_back(std::move(item));
  }
}

// Every synthetic string stored in [EA1, EA2).
void idalib_synth_strings_range(
    std::uint64_t ea1,
    std::uint64_t ea2,
    rust::Vec<synth_string_info_t> &out) {
  synth_strings_t strings;
  synth_string_get_range(&strings, static_cast<ea_t>(ea1), static_cast<ea_t>(ea2));
  idalib_push_synth_strings(strings, out);
}

// Synthetic strings the instruction at EA uses or builds.
bool idalib_synth_strings_related(std::uint64_t ea, rust::Vec<synth_string_info_t> &out) {
  synth_strings_t strings;
  if (!synth_string_get_related(&strings, static_cast<ea_t>(ea))) {
    return false;
  }
  idalib_push_synth_strings(strings, out);
  return true;
}

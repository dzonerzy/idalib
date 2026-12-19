#pragma once

#include "typeinf.hpp"
#include "nalt.hpp"
#include "lines.hpp"

#include "cxx.h"

// Get the type string at an address (e.g., "int", "char *", "struct foo")
// Returns empty string if no type is defined at the address
rust::String idalib_get_type_str(ea_t ea) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea)) {
    qstring out;
    if (tif.print(&out)) {
      return rust::String(out.c_str());
    }
  }
  return rust::String("");
}

// Get the type of an operand at an address
// Returns empty string if no type is defined for the operand
rust::String idalib_get_op_type_str(ea_t ea, int n) {
  tinfo_t tif;
  if (get_op_tinfo(&tif, ea, n)) {
    qstring out;
    if (tif.print(&out)) {
      return rust::String(out.c_str());
    }
  }
  return rust::String("");
}

// Print the type at an address using IDA's print_type function
// This gives a more complete representation including the name
rust::String idalib_print_type(ea_t ea, int flags) {
  qstring out;
  if (print_type(&out, ea, flags)) {
    return rust::String(out.c_str());
  }
  return rust::String("");
}

// Check if a type is defined at an address
bool idalib_has_type(ea_t ea) {
  tinfo_t tif;
  return get_tinfo(&tif, ea);
}

// Delete the type at an address
void idalib_del_type(ea_t ea) {
  del_tinfo(ea);
}

// Parse a C declaration and apply it to an address
// decl: C declaration string (e.g., "int foo" or "void __stdcall func(int x)")
// Returns true on success
bool idalib_apply_cdecl(ea_t ea, const char *decl) {
  tinfo_t tif;
  qstring name;
  
  // Parse the declaration
  if (!parse_decl(&tif, &name, nullptr, decl, PT_SIL)) {
    return false;
  }
  
  // Apply the type
  return apply_tinfo(ea, tif, TINFO_DEFINITE);
}

// Parse a C declaration and return the resulting type string
// This is useful for validating type strings
rust::String idalib_parse_decl(const char *decl) {
  tinfo_t tif;
  qstring name;
  
  if (parse_decl(&tif, &name, nullptr, decl, PT_SIL)) {
    qstring out;
    if (tif.print(&out, name.empty() ? nullptr : name.c_str())) {
      return rust::String(out.c_str());
    }
  }
  return rust::String("");
}

// Parse a C type declaration and save it to the local type library
// decl: C declaration string (e.g., "struct Foo { int a; int b; };")
// Returns the ordinal of the created type, or 0 on failure
uint32_t idalib_parse_and_save_type(const char *decl) {
  tinfo_t tif;
  qstring name;
  
  // Parse the declaration
  if (!parse_decl(&tif, &name, nullptr, decl, PT_SIL)) {
    return 0;
  }
  
  // If no name was extracted, we can't save it
  if (name.empty()) {
    return 0;
  }
  
  // Save it to the local type library
  tinfo_code_t code = tif.set_named_type(nullptr, name.c_str(), NTF_TYPE);
  if (code != TERR_OK) {
    // If type already exists, try with NTF_REPLACE
    code = tif.set_named_type(nullptr, name.c_str(), NTF_REPLACE);
    if (code != TERR_OK) {
      return 0;
    }
  }
  
  return tif.get_ordinal();
}

// Parse multiple C declarations and save them to the local type library
// decls: C declarations text (can contain multiple struct/enum/typedef declarations)
// Returns the number of types successfully created
//
// Note: IDA's parse_decls() returns the number of ERRORS (0 = success), not the
// number of types created. So we use a manual parsing approach to count types.
uint32_t idalib_parse_and_save_types(const char *decls) {
  uint32_t count = 0;
  
  // Manually split and parse each declaration
  // This handles cases like "struct A { int x; }; struct B { int y; };"
  qstring input(decls);
  qstring current_decl;
  int brace_depth = 0;
  
  for (size_t i = 0; i < input.length(); i++) {
    char c = input[i];
    current_decl.append(c);
    
    if (c == '{') {
      brace_depth++;
    } else if (c == '}') {
      brace_depth--;
    } else if (c == ';' && brace_depth == 0) {
      // End of a declaration - try to parse and save it
      current_decl.trim2();
      if (!current_decl.empty()) {
        tinfo_t tif;
        qstring name;
        if (parse_decl(&tif, &name, nullptr, current_decl.c_str(), PT_SIL)) {
          if (!name.empty()) {
            tinfo_code_t code = tif.set_named_type(nullptr, name.c_str(), NTF_TYPE);
            if (code == TERR_OK || code == TERR_DUPNAME) {
              count++;
            } else {
              // Try with replace flag
              code = tif.set_named_type(nullptr, name.c_str(), NTF_REPLACE);
              if (code == TERR_OK) {
                count++;
              }
            }
          }
        }
      }
      current_decl.clear();
    }
  }
  
  return count;
}

// Get the size of a type at an address (in bytes)
// Returns 0 if no type is defined
uint64_t idalib_get_type_size(ea_t ea) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea)) {
    return tif.get_size();
  }
  return 0;
}

// Check if type at address is a pointer
bool idalib_is_ptr_type(ea_t ea) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea)) {
    return tif.is_ptr();
  }
  return false;
}

// Check if type at address is a function
bool idalib_is_func_type(ea_t ea) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea)) {
    return tif.is_func();
  }
  return false;
}

// Check if type at address is a struct/union
bool idalib_is_struct_type(ea_t ea) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea)) {
    return tif.is_struct() || tif.is_union();
  }
  return false;
}

// Check if type at address is an array
bool idalib_is_array_type(ea_t ea) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea)) {
    return tif.is_array();
  }
  return false;
}

// Check if type at address is an enum
bool idalib_is_enum_type(ea_t ea) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea)) {
    return tif.is_enum();
  }
  return false;
}

// Get the function prototype as a string (for function addresses)
rust::String idalib_get_func_prototype(ea_t ea) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea) && tif.is_func()) {
    qstring out;
    // Print with function arguments
    if (tif.print(&out, nullptr, PRTYPE_1LINE)) {
      return rust::String(out.c_str());
    }
  }
  return rust::String("");
}

// ============================================================================
// Named Type Operations
// ============================================================================

// Apply a named type from the type library to an address
// name: name of the type in the type library (e.g., "SOCKET", "HANDLE", "FILE")
// Returns true on success
bool idalib_apply_named_type(ea_t ea, const char *name) {
  return apply_named_type(ea, name);
}

// Get a named type from the type library and return its string representation
// name: name of the type (e.g., "SOCKET", "HANDLE", "size_t")
// Returns empty string if type not found
rust::String idalib_get_named_type(const char *name) {
  tinfo_t tif;
  if (tif.get_named_type(nullptr, name)) {
    qstring out;
    if (tif.print(&out)) {
      return rust::String(out.c_str());
    }
  }
  return rust::String("");
}

// Check if a named type exists in the type library
bool idalib_has_named_type(const char *name) {
  tinfo_t tif;
  return tif.get_named_type(nullptr, name);
}

// Get the size of a named type
uint64_t idalib_get_named_type_size(const char *name) {
  tinfo_t tif;
  if (tif.get_named_type(nullptr, name)) {
    return tif.get_size();
  }
  return 0;
}

// Get the TID (type ID) for a named type
// Returns BADADDR if not found
uint64_t idalib_get_named_type_tid(const char *name) {
  return get_named_type_tid(name);
}

// ============================================================================
// Numbered Type Operations (ordinal-based access to local types)
// ============================================================================

// Get the number of local types
uint32_t idalib_get_ordinal_count() {
  return get_ordinal_count(nullptr);
}

// Get a type by its ordinal number
rust::String idalib_get_numbered_type(uint32_t ordinal) {
  tinfo_t tif;
  if (tif.get_numbered_type(nullptr, ordinal)) {
    qstring out;
    if (tif.print(&out)) {
      return rust::String(out.c_str());
    }
  }
  return rust::String("");
}

// Get the name of a numbered type
rust::String idalib_get_numbered_type_name(uint32_t ordinal) {
  const char *name = get_numbered_type_name(nullptr, ordinal);
  if (name != nullptr) {
    return rust::String(name);
  }
  return rust::String("");
}

// ============================================================================
// UDT (Struct/Union) Operations
// ============================================================================

// Get the number of members in a struct/union at an address
int32_t idalib_get_udt_member_count(ea_t ea) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea) && (tif.is_struct() || tif.is_union())) {
    udt_type_data_t udt;
    if (tif.get_udt_details(&udt)) {
      return static_cast<int32_t>(udt.size());
    }
  }
  return -1;
}

// Get information about a UDT member by index
// Returns: "name|type|offset|size" or empty string if not found
rust::String idalib_get_udt_member_info(ea_t ea, uint32_t index) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea) && (tif.is_struct() || tif.is_union())) {
    udt_type_data_t udt;
    if (tif.get_udt_details(&udt) && index < udt.size()) {
      const udm_t &member = udt[index];
      qstring type_str;
      member.type.print(&type_str);
      
      qstring result;
      result.sprnt("%s|%s|%llu|%llu",
                   member.name.c_str(),
                   type_str.c_str(),
                   (unsigned long long)(member.offset / 8),  // Convert bits to bytes
                   (unsigned long long)member.size);
      return rust::String(result.c_str());
    }
  }
  return rust::String("");
}

// Get the total size of a UDT at an address
uint64_t idalib_get_udt_size(ea_t ea) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea) && (tif.is_struct() || tif.is_union())) {
    udt_type_data_t udt;
    if (tif.get_udt_details(&udt)) {
      return udt.total_size;
    }
  }
  return 0;
}

// Check if UDT at address is a union (vs struct)
bool idalib_is_udt_union(ea_t ea) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea)) {
    return tif.is_union();
  }
  return false;
}

// Find a UDT member by name and return its index (-1 if not found)
int32_t idalib_find_udt_member_by_name(ea_t ea, const char *name) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea) && (tif.is_struct() || tif.is_union())) {
    udt_type_data_t udt;
    if (tif.get_udt_details(&udt)) {
      return static_cast<int32_t>(udt.find_member(name));
    }
  }
  return -1;
}

// Find the UDT member at a given byte offset
int32_t idalib_find_udt_member_by_offset(ea_t ea, uint64_t offset) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea) && (tif.is_struct() || tif.is_union())) {
    // find_udm expects offset in bits
    return tif.find_udm(offset * 8, STRMEM_AUTO);
  }
  return -1;
}

// ============================================================================
// Named UDT Operations (by type name instead of address)
// ============================================================================

// Get the number of members in a named struct/union
int32_t idalib_get_named_udt_member_count(const char *name) {
  tinfo_t tif;
  if (tif.get_named_type(nullptr, name) && (tif.is_struct() || tif.is_union())) {
    udt_type_data_t udt;
    if (tif.get_udt_details(&udt)) {
      return static_cast<int32_t>(udt.size());
    }
  }
  return -1;
}

// Get information about a named UDT member by index
rust::String idalib_get_named_udt_member_info(const char *name, uint32_t index) {
  tinfo_t tif;
  if (tif.get_named_type(nullptr, name) && (tif.is_struct() || tif.is_union())) {
    udt_type_data_t udt;
    if (tif.get_udt_details(&udt) && index < udt.size()) {
      const udm_t &member = udt[index];
      qstring type_str;
      member.type.print(&type_str);
      
      qstring result;
      result.sprnt("%s|%s|%llu|%llu",
                   member.name.c_str(),
                   type_str.c_str(),
                   (unsigned long long)(member.offset / 8),
                   (unsigned long long)member.size);
      return rust::String(result.c_str());
    }
  }
  return rust::String("");
}

// Get the total size of a named UDT
uint64_t idalib_get_named_udt_size(const char *name) {
  tinfo_t tif;
  if (tif.get_named_type(nullptr, name) && (tif.is_struct() || tif.is_union())) {
    udt_type_data_t udt;
    if (tif.get_udt_details(&udt)) {
      return udt.total_size;
    }
  }
  return 0;
}

// Check if named type is a union
bool idalib_is_named_udt_union(const char *name) {
  tinfo_t tif;
  if (tif.get_named_type(nullptr, name)) {
    return tif.is_union();
  }
  return false;
}

// Find a member by name in a named UDT
int32_t idalib_find_named_udt_member_by_name(const char *udt_name, const char *member_name) {
  tinfo_t tif;
  if (tif.get_named_type(nullptr, udt_name) && (tif.is_struct() || tif.is_union())) {
    udt_type_data_t udt;
    if (tif.get_udt_details(&udt)) {
      return static_cast<int32_t>(udt.find_member(member_name));
    }
  }
  return -1;
}

// Find member by offset in a named UDT
int32_t idalib_find_named_udt_member_by_offset(const char *name, uint64_t offset) {
  tinfo_t tif;
  if (tif.get_named_type(nullptr, name) && (tif.is_struct() || tif.is_union())) {
    return tif.find_udm(offset * 8, STRMEM_AUTO);
  }
  return -1;
}

// ============================================================================
// Enum Operations
// ============================================================================

// Get the number of members in an enum at an address
int32_t idalib_get_enum_member_count(ea_t ea) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea) && tif.is_enum()) {
    enum_type_data_t etd;
    if (tif.get_enum_details(&etd)) {
      return static_cast<int32_t>(etd.size());
    }
  }
  return -1;
}

// Get enum member info by index
// Returns: "name|value" or empty string if not found
rust::String idalib_get_enum_member_info(ea_t ea, uint32_t index) {
  tinfo_t tif;
  if (get_tinfo(&tif, ea) && tif.is_enum()) {
    enum_type_data_t etd;
    if (tif.get_enum_details(&etd) && index < etd.size()) {
      const edm_t &member = etd[index];
      qstring result;
      result.sprnt("%s|%llu", member.name.c_str(), (unsigned long long)member.value);
      return rust::String(result.c_str());
    }
  }
  return rust::String("");
}

// Get enum member count for a named enum
int32_t idalib_get_named_enum_member_count(const char *name) {
  tinfo_t tif;
  if (tif.get_named_type(nullptr, name) && tif.is_enum()) {
    enum_type_data_t etd;
    if (tif.get_enum_details(&etd)) {
      return static_cast<int32_t>(etd.size());
    }
  }
  return -1;
}

// Get named enum member info by index
rust::String idalib_get_named_enum_member_info(const char *name, uint32_t index) {
  tinfo_t tif;
  if (tif.get_named_type(nullptr, name) && tif.is_enum()) {
    enum_type_data_t etd;
    if (tif.get_enum_details(&etd) && index < etd.size()) {
      const edm_t &member = etd[index];
      qstring result;
      result.sprnt("%s|%llu", member.name.c_str(), (unsigned long long)member.value);
      return rust::String(result.c_str());
    }
  }
  return rust::String("");
}

// ============================================================================
// Import Type Library
// ============================================================================

// Import a type library (.til file)
// Returns true on success
bool idalib_import_type_library(const char *tilname) {
  return add_til(tilname, ADDTIL_DEFAULT) != 0;
}

// List loaded type libraries
// Returns semicolon-separated list of loaded til names
rust::String idalib_get_loaded_tils() {
  qstring result;
  til_t *idati = get_idati();
  if (idati == nullptr) {
    return rust::String("");
  }
  int n = idati->nbases;
  for (int i = 0; i < n; i++) {
    til_t *til = idati->base[i];
    if (til != nullptr && til->name != nullptr) {
      if (!result.empty()) {
        result.append(";");
      }
      result.append(til->name);
    }
  }
  return rust::String(result.c_str());
}

// ============================================================================
// UDT Creation and Modification Operations
// ============================================================================

// Create an empty struct/union in the local type library
// name: name of the new struct/union
// is_union: true for union, false for struct
// Returns the ordinal of the new type, or 0 on failure
uint32_t idalib_create_udt(const char *name, bool is_union) {
  // First check if type already exists
  tinfo_t existing;
  if (existing.get_named_type(nullptr, name)) {
    return 0;  // Type already exists
  }
  
  // Create the UDT
  tinfo_t tif;
  if (!tif.create_udt(is_union)) {
    return 0;
  }
  
  // Save it to the local type library with the given name
  tinfo_code_t code = tif.set_named_type(nullptr, name, NTF_TYPE);
  if (code != TERR_OK) {
    return 0;
  }
  
  return tif.get_ordinal();
}

// Add a member to a struct/union by type name
// udt_name: name of the struct/union to modify
// member_name: name of the new member
// member_type: C type declaration for the member (e.g., "int", "char *", "unsigned long")
// offset: bit offset where to place the member (use -1 for auto-placement at end)
// Returns tinfo_code_t value (TERR_OK = 0 on success)
int32_t idalib_add_udt_member(const char *udt_name, const char *member_name, const char *member_type, int64_t offset) {
  tinfo_t tif;
  if (!tif.get_named_type(nullptr, udt_name)) {
    return TERR_BAD_TYPE;
  }
  
  if (!tif.is_struct() && !tif.is_union()) {
    return TERR_BAD_TYPE;
  }
  
  // Parse the member type - try multiple approaches
  tinfo_t mtif;
  qstring mname;
  bool parsed = false;
  
  // First try: parse as "type name;" (full declaration with semicolon)
  qstring decl_full;
  decl_full.sprnt("%s %s;", member_type, member_name);
  if (parse_decl(&mtif, &mname, nullptr, decl_full.c_str(), PT_SIL)) {
    parsed = true;
  }
  
  // Second try: parse as "type name" (without semicolon)
  if (!parsed) {
    qstring decl_no_semi;
    decl_no_semi.sprnt("%s %s", member_type, member_name);
    if (parse_decl(&mtif, &mname, nullptr, decl_no_semi.c_str(), PT_SIL)) {
      parsed = true;
    }
  }
  
  // Third try: just the type itself with semicolon
  if (!parsed) {
    qstring type_with_semi;
    type_with_semi.sprnt("%s;", member_type);
    if (parse_decl(&mtif, &mname, nullptr, type_with_semi.c_str(), PT_SIL)) {
      parsed = true;
    }
  }
  
  // Fourth try: just the type itself
  if (!parsed) {
    if (parse_decl(&mtif, &mname, nullptr, member_type, PT_SIL)) {
      parsed = true;
    }
  }
  
  // Fifth try: look up as a named type
  if (!parsed) {
    if (mtif.get_named_type(nullptr, member_type)) {
      parsed = true;
    }
  }
  
  if (!parsed) {
    return TERR_BAD_TYPE;
  }
  
  // Get current UDT data to calculate proper offset
  udt_type_data_t udt;
  if (!tif.get_udt_details(&udt)) {
    return TERR_BAD_TYPE;
  }
  
  // Calculate offset in bits
  uint64_t bit_offset = 0;
  if (offset < 0) {
    // Auto-place at end: calculate based on existing members
    if (udt.size() > 0) {
      // Get last member's end position
      const udm_t &last = udt.back();
      bit_offset = last.offset + last.size;
    }
  } else {
    bit_offset = static_cast<uint64_t>(offset) * 8;
  }
  
  // Add the member using udm_t
  udm_t udm;
  udm.offset = bit_offset;
  udm.size = mtif.get_size() * 8;  // size in bits
  udm.type = mtif;
  udm.name = member_name;
  
  udt.push_back(udm);
  
  // Create new tinfo with updated UDT
  tinfo_t new_tif;
  if (!new_tif.create_udt(udt, tif.is_union() ? BTF_UNION : BTF_STRUCT)) {
    return TERR_BAD_TYPE;
  }
  
  // Save back to type library
  tinfo_code_t code = new_tif.set_named_type(nullptr, udt_name, NTF_REPLACE);
  return static_cast<int32_t>(code);
}

// Delete a member from a struct/union by index
// udt_name: name of the struct/union to modify
// member_index: index of the member to delete
// Returns tinfo_code_t value (TERR_OK = 0 on success)
int32_t idalib_del_udt_member(const char *udt_name, uint32_t member_index) {
  tinfo_t tif;
  if (!tif.get_named_type(nullptr, udt_name)) {
    return TERR_BAD_TYPE;
  }
  
  if (!tif.is_struct() && !tif.is_union()) {
    return TERR_BAD_TYPE;
  }
  
  tinfo_code_t code = tif.del_udm(member_index);
  return static_cast<int32_t>(code);
}

// Delete multiple members from a struct/union by index range
// udt_name: name of the struct/union to modify
// start_index: first member to delete (inclusive)
// end_index: last member to delete (exclusive)
// Returns tinfo_code_t value (TERR_OK = 0 on success)
int32_t idalib_del_udt_members(const char *udt_name, uint32_t start_index, uint32_t end_index) {
  tinfo_t tif;
  if (!tif.get_named_type(nullptr, udt_name)) {
    return TERR_BAD_TYPE;
  }
  
  if (!tif.is_struct() && !tif.is_union()) {
    return TERR_BAD_TYPE;
  }
  
  tinfo_code_t code = tif.del_udms(start_index, end_index);
  return static_cast<int32_t>(code);
}

// ============================================================================
// Struct Field XRefs
// ============================================================================

// Get the TID (type ID) for a struct/union member
// This TID can be used to find xrefs to the member
// udt_name: name of the struct/union
// member_index: index of the member
// Returns the TID, or BADADDR if not found
uint64_t idalib_get_udt_member_tid(const char *udt_name, uint32_t member_index) {
  tinfo_t tif;
  if (!tif.get_named_type(nullptr, udt_name)) {
    return BADADDR;
  }
  
  if (!tif.is_struct() && !tif.is_union()) {
    return BADADDR;
  }
  
  return tif.get_udm_tid(member_index);
}

// Get xrefs to a struct/union member
// udt_name: name of the struct/union
// member_index: index of the member
// Returns semicolon-separated list of addresses that reference this member
rust::String idalib_get_udt_member_xrefs(const char *udt_name, uint32_t member_index) {
  tinfo_t tif;
  if (!tif.get_named_type(nullptr, udt_name)) {
    return rust::String("");
  }
  
  if (!tif.is_struct() && !tif.is_union()) {
    return rust::String("");
  }
  
  tid_t tid = tif.get_udm_tid(member_index);
  if (tid == BADADDR) {
    return rust::String("");
  }
  
  qstring result;
  xrefblk_t xb;
  // XREF_TID tells xrefblk to treat the address as a type ID
  for (bool ok = xb.first_to(tid, XREF_DATA); ok; ok = xb.next_to()) {
    if (!result.empty()) {
      result.append(";");
    }
    result.cat_sprnt("0x%llx", (unsigned long long)xb.from);
  }
  
  return rust::String(result.c_str());
}

// Get xrefs to a named type (struct/union/enum)
// type_name: name of the type
// Returns semicolon-separated list of addresses that reference this type
rust::String idalib_get_type_xrefs(const char *type_name) {
  tid_t tid = get_named_type_tid(type_name);
  if (tid == BADADDR) {
    return rust::String("");
  }
  
  qstring result;
  xrefblk_t xb;
  for (bool ok = xb.first_to(tid, XREF_DATA); ok; ok = xb.next_to()) {
    if (!result.empty()) {
      result.append(";");
    }
    result.cat_sprnt("0x%llx", (unsigned long long)xb.from);
  }
  
  return rust::String(result.c_str());
}

#include "hexrays.hpp"
#include "typeinf.hpp"
#include "pro.h"
#include "cxx.h"

#include <set>
#include <sstream>
#include <vector>

struct idalib_string_sink_t : text_sink_t {
  std::ostringstream buf;

  int idaapi print(const char *str) override {
    buf << str;
    return 0;
  }
};

// Call `print_decls()` with the current IDB's type library (`get_idati()`).
// Return the declarations as a string.
//
// Throw if `print_decls()` signals a hard failure (return value == 0).
rust::String idalib_format_decls(uint32 flags) {
  idalib_string_sink_t sink;
  int result = print_decls(sink, get_idati(), nullptr, flags);
  if (result == 0) {
    throw std::runtime_error("print_decls failed");
  }
  return rust::String(sink.buf.str());
}

// Collect named-type ordinals reachable from `root` into `seen`.
// Stop at typeref boundaries: `print_decls(PDF_INCL_DEPS)` handles the
// transitive closure from those seeds, so only direct references are needed.
static void collect_tinfo_ordinals(
    const tinfo_t &root,
    std::set<uint32> &seen) {
  std::vector<tinfo_t> worklist = {root};

  while (!worklist.empty()) {
    tinfo_t tif = worklist.back();
    worklist.pop_back();

    if (!tif.is_correct()) {
      continue;
    }

    if (tif.is_typeref()) {
      uint32 ordinal = tif.get_ordinal();
      if (ordinal != 0) {
        seen.insert(ordinal);
      }
      continue;
    }

    if (tif.is_ptr()) {
      ptr_type_data_t pointer;
      if (tif.get_ptr_details(&pointer)) {
        worklist.push_back(pointer.obj_type);
      }
      continue;
    }

    if (tif.is_array()) {
      array_type_data_t array;
      if (tif.get_array_details(&array)) {
        worklist.push_back(array.elem_type);
      }
      continue;
    }

    if (!tif.is_func()) {
      continue;
    }

    func_type_data_t function;
    if (!tif.get_func_details(&function)) {
      continue;
    }

    worklist.push_back(function.rettype);
    for (const auto &argument : function) {
      worklist.push_back(argument.type);
    }
  }
}

// Collect named-type ordinals used by a decompiled function's local variables
// (arguments, return value, locals) and emit just those types plus their
// transitive dependencies (via `PDF_INCL_DEPS`).
//
// Throw if `print_decls()` signals a hard failure (return value == 0).
rust::String idalib_format_cfunc_decls(cfunc_t *cfunc, uint32 flags) {
  if (cfunc == nullptr) {
    return rust::String();
  }

  // `lvars_t` covers arguments (`CVAR_ARG`), the return value
  // (`CVAR_RESULT`), and all locals.
  lvars_t *lvars = cfunc->get_lvars();
  if (lvars == nullptr) {
    return rust::String();
  }

  std::set<uint32> seen;
  for (const auto &local : *lvars) {
    collect_tinfo_ordinals(local.tif, seen);
  }

  if (seen.empty()) {
    return rust::String();
  }

  ordvec_t ordinals;
  for (uint32 ordinal : seen) {
    ordinals.push_back(ordinal);
  }

  idalib_string_sink_t sink;
  int result = print_decls(sink, get_idati(), &ordinals, flags);
  if (result == 0) {
    throw std::runtime_error("print_decls failed");
  }
  return rust::String(sink.buf.str());
}

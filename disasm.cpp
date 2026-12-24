#include "disasm.h"
#include <cstring>

// Disassembles STIND instructions having a single byte.
static uint32_t disasm_stind_instruction(const uint8_t* buffer, const int32_t remaining, char* mnemonics)
{
	if (*buffer == INSN_STIND_I1) strcpy(mnemonics, "stind.i1");
	else if (*buffer == INSN_STIND_I2) strcpy(mnemonics, "stind.i2");
	else if (*buffer == INSN_STIND_I4) strcpy(mnemonics, "stind.i4");
	else if (*buffer == INSN_STIND_I8) strcpy(mnemonics, "stind.i8");
	else if (*buffer == INSN_STIND_R4) strcpy(mnemonics, "stind.r4");
	else if (*buffer == INSN_STIND_R8) strcpy(mnemonics, "stind.r8");
	else if (*buffer == INSN_STIND_I) strcpy(mnemonics, "stind.i");
	else if (*buffer == INSN_STIND_REF) strcpy(mnemonics, "stind.ref");
	return 1;
}

// Disassembles the switch instruction and its jump table.
static uint32_t disasm_switch_instruction(const uint8_t* buffer, const int32_t remaining, instruction& insn, char* mnemonics)
{
	// We need at least the uint32 that hands us over the number of successive entries.
	if (remaining < 5) return 0;

	// Get number of jump table entries and test the available memory. Since we are casting and calculating signed integers,
	// make sure we don't hit an integer overflow or underflow.
	const uint32_t num_entries = *((uint32_t*)&buffer[1]);
	if (num_entries >= 0x1FFFFFFF) return 0;
	if (remaining - 5 < (int32_t)(num_entries * sizeof(int32_t))) return 0;

	// Set the operand value to the number of switch targets.
	insn.operand = num_entries;

	// For now, we will just set the mnemonics and return the instruction properties required for length disassembly.
	// Operand length is set to the number of targets value; we ignore the actual targets for now.
	strcpy(mnemonics, "switch");
	insn.category = instruction_category::branch;
	insn.operand_length = sizeof(uint32_t);
	return 5 + num_entries * sizeof(int32_t);
}

// Disassembles LDARG or LDARGA instructions.
static uint32_t disasm_ld_st_instruction(const uint8_t opcode, const uint8_t* buffer, const int32_t remaining, instruction& insn, char* mnemonics)
{
	// Check if there is enough memory available for the operand.
	if (remaining < 4) return 0;

	// Store instructions have a different category than load instructions.
	if (opcode == OPCODE_STLOC || opcode == OPCODE_STARG)
	{
		insn.category = instruction_category::store;
		if (opcode == OPCODE_STARG) strcpy(mnemonics, "starg");
		else if (opcode == OPCODE_STLOC) strcpy(mnemonics, "stloc");
	}
	else
	{
		insn.category = instruction_category::load;
		if (opcode == OPCODE_LDARG) strcpy(mnemonics, "ldarg");
		else if (opcode == OPCODE_LDARGA) strcpy(mnemonics, "ldarga");
		else if (opcode == OPCODE_LDLOC) strcpy(mnemonics, "ldloc");
		else if (opcode == OPCODE_LDLOCA) strcpy(mnemonics, "ldloca");
	}

	// Set instruction properties.
	insn.operand = *((uint16_t*)&buffer[2]);
	insn.operand_length = sizeof(uint16_t);
	return 4;
}

// Disassembles a dual-byte instruction having a metadata token as argument.
static uint32_t disasm_token_dual_instruction(const uint8_t opcode, const uint8_t* buffer, const int32_t remaining, instruction& insn, char* mnemonics)
{
	// We need enough available memory for the metadata token operand.
	if (remaining < 6) return 0;

	// Set the correct name of the instruction.
	switch (opcode)
	{
	case OPCODE_SIZEOF:
		insn.category = instruction_category::misc;
		strcpy(mnemonics, "sizeof");
		break;
	case OPCODE_LDFTN:
		insn.category = instruction_category::load;
		strcpy(mnemonics, "ldftn");
		break;
	case OPCODE_LDVIRTFTN:
		insn.category = instruction_category::load;
		strcpy(mnemonics, "ldvirtftn");
		break;
	case OPCODE_INITOBJ:
		insn.category = instruction_category::misc;
		strcpy(mnemonics, "initobj");
		break;
	case OPCODE_CONSTRAINED_:
		insn.category = instruction_category::prefix;
		strcpy(mnemonics, "constrained.");
		break;
	}

	// Set instruction properties.
	insn.has_metadata_token = true;
	insn.operand = *(uint32_t*)(buffer + 2);
	insn.operand_length = sizeof(uint32_t);
	return 6;
}

// Disassembles instructions having a single byte and metadata token as operand.
static uint32_t disasm_token_single_instruction(const uint8_t opcode, const uint8_t* buffer, const int32_t remaining, instruction& insn, char* mnemonics)
{
	// We need enough available memory for the metadata token operand.
	if (remaining < 5) return 0;

	// Set the correct name of the instruction.
	switch (opcode)
	{
	case INSN_LDFLD:
		insn.category = instruction_category::load;
		strcpy(mnemonics, "ldfld");
		break;
	case INSN_LDFLD_A:
		insn.category = instruction_category::load;
		strcpy(mnemonics, "ldflda");
		break;
	case INSN_CALL:
		insn.category = instruction_category::branch;
		strcpy(mnemonics, "call");
		break;
	case INSN_CALLI:
		insn.category = instruction_category::branch;
		strcpy(mnemonics, "calli");
		break;
	case INSN_STELEM:
		insn.category = instruction_category::store;
		strcpy(mnemonics, "stelem");
		break;
	case INSN_LDELEM:
		insn.category = instruction_category::load;
		strcpy(mnemonics, "ldelem");
		break;
	case INSN_LDELEMA:
		insn.category = instruction_category::load;
		strcpy(mnemonics, "ldelema");
		break;
	case INSN_LDOBJ:
		insn.category = instruction_category::load;
		strcpy(mnemonics, "ldobj");
		break;
	case INSN_LDSTR:
		insn.category = instruction_category::load;
		strcpy(mnemonics, "ldstr");
		break;
	case INSN_LDTOKEN:
		insn.category = instruction_category::load;
		strcpy(mnemonics, "ldtoken");
		break;
	case INSN_ISINST:
		insn.category = instruction_category::misc;
		strcpy(mnemonics, "isinst");
		break;
	case INSN_CPOBJ:
		insn.category = instruction_category::misc;
		strcpy(mnemonics, "cpobj");
		break;
	case INSN_CASTCLASS:
		insn.category = instruction_category::misc;
		strcpy(mnemonics, "castclass");
		break;
	case INSN_CALLVIRT:
		insn.category = instruction_category::branch;
		strcpy(mnemonics, "callvirt");
		break;
	case INSN_BOX:
		insn.category = instruction_category::misc;
		strcpy(mnemonics, "box");
		break;
	case INSN_NEWARR:
		insn.category = instruction_category::misc;
		strcpy(mnemonics, "newarr");
		break;
	case INSN_NEWOBJ:
		insn.category = instruction_category::misc;
		strcpy(mnemonics, "newobj");
		break;
	case INSN_STOBJ:
		insn.category = instruction_category::store;
		strcpy(mnemonics, "stobj");
		break;
	case INSN_STFLD:
		insn.category = instruction_category::store;
		strcpy(mnemonics, "stfld");
		break;
	case INSN_STSFLD:
		insn.category = instruction_category::store;
		strcpy(mnemonics, "stsfld");
		break;
	case INSN_UNBOX:
		insn.category = instruction_category::misc;
		strcpy(mnemonics, "unbox");
		break;
	case INSN_UNBOX_ANY:
		insn.category = instruction_category::misc;
		strcpy(mnemonics, "unbox.any");
		break;
	case INSN_LDSFLD:
		insn.category = instruction_category::load;
		strcpy(mnemonics, "ldsfld");
		break;
	case INSN_LDSFLD_A:
		insn.category = instruction_category::load;
		strcpy(mnemonics, "ldsflda");
		break;
	case INSN_JMP:
		insn.category = instruction_category::branch;
		strcpy(mnemonics, "jmp");
		break;
	case INSN_MKREFANY:
		insn.category = instruction_category::misc;
		strcpy(mnemonics, "mkrefany");
		break;
	case INSN_REFANYVAL:
		insn.category = instruction_category::misc;
		strcpy(mnemonics, "refanyval");
		break;
	}

	// Set instruction properties.
	insn.has_metadata_token = true;
	insn.operand = *(uint32_t*)(buffer + 1);
	insn.operand_length = sizeof(uint32_t);
	return 5;
}

// Disassembles branch instructions having a full, 4-byte operand.
static uint32_t disasm_long_branch_instruction(const uint8_t opcode, const uint8_t* buffer, const int32_t remaining, instruction& insn, char* mnemonics)
{
	// We need enough available memory for the offset operand.
	if (remaining < 5) return 0;

	// Set the correct name of the instruction.
	switch (opcode)
	{
	case INSN_BR:
		strcpy(mnemonics, "br");
		break;
	case INSN_BEQ:
		strcpy(mnemonics, "beq");
		break;
	case INSN_BGE:
		strcpy(mnemonics, "bge");
		break;
	case INSN_BGE_UN:
		strcpy(mnemonics, "bge.un");
		break;
	case INSN_BGT:
		strcpy(mnemonics, "bgt");
		break;
	case INSN_BGT_UN:
		strcpy(mnemonics, "bgt.un");
		break;
	case INSN_BLE:
		strcpy(mnemonics, "ble");
		break;
	case INSN_BLE_UN:
		strcpy(mnemonics, "ble.un");
		break;
	case INSN_BLT:
		strcpy(mnemonics, "blt");
		break;
	case INSN_BLT_UN:
		strcpy(mnemonics, "blt.un");
		break;
	case INSN_BNE_UN:
		strcpy(mnemonics, "bne.un");
		break;
	case INSN_BRFALSE:
		strcpy(mnemonics, "brfalse");
		break;
	case INSN_BRTRUE:
		strcpy(mnemonics, "brtrue");
		break;
	case INSN_LEAVE:
		strcpy(mnemonics, "leave");
		break;
	}

	// Set instruction properties.
	insn.category = instruction_category::branch;
	insn.operand = *(uint32_t*)(buffer + 1);
	insn.operand_length = sizeof(uint32_t);
	return 5;
}

// Disassembles branch instructions having a short, 1-byte operand.
static uint32_t disasm_short_branch_instruction(const uint8_t opcode, const uint8_t* buffer, const int32_t remaining, instruction& insn, char* mnemonics)
{
	// We need enough available memory for the short branch operand.
	if (remaining < 2) return 0;

	// Set the correct name of the instruction.
	switch (opcode)
	{
	case INSN_BR_S:
		strcpy(mnemonics, "br.s");
		break;
	case INSN_BEQ_S:
		strcpy(mnemonics, "beq.s");
		break;
	case INSN_BGE_S:
		strcpy(mnemonics, "bge.s");
		break;
	case INSN_BGE_UN_S:
		strcpy(mnemonics, "bge.un.s");
		break;
	case INSN_BGT_S:
		strcpy(mnemonics, "bgt.s");
		break;
	case INSN_BGT_UN_S:
		strcpy(mnemonics, "bgt.un.s");
		break;
	case INSN_BLE_S:
		strcpy(mnemonics, "ble.s");
		break;
	case INSN_BLE_UN_S:
		strcpy(mnemonics, "ble.un.s");
		break;
	case INSN_BLT_S:
		strcpy(mnemonics, "blt.s");
		break;
	case INSN_BLT_UN_S:
		strcpy(mnemonics, "blt.un.s");
		break;
	case INSN_BNE_UN_S:
		strcpy(mnemonics, "bne.un.s");
		break;
	case INSN_BRFALSE_S:
		strcpy(mnemonics, "brfalse.s");
		break;
	case INSN_BRTRUE_S:
		strcpy(mnemonics, "brtrue.s");
		break;
	case INSN_LEAVE_S:
		strcpy(mnemonics, "leave.s");
		break;
	}

	// Set instruction properties.
	insn.category = instruction_category::branch;
	insn.operand = *(buffer + 1);
	insn.operand_length = sizeof(uint8_t);
	return 2;
}

// Disassembles  instructions having a long long, 8-byte operand.
static uint32_t disasm_long_long_instruction(const uint8_t opcode, const uint8_t* buffer, const int32_t remaining, instruction& insn, char* mnemonics)
{
	// We need enough available memory for the long branch operand.
	if (remaining < 9) return 0;

	// Set the correct name of the instruction.
	switch (opcode)
	{
	case INSN_LDC_I8:
		strcpy(mnemonics, "ldc.i8");
		break;
	case INSN_LDC_R8:
		strcpy(mnemonics, "ldc.r8");
		break;
	}

	// Set instruction properties.
	insn.category = instruction_category::load;
	insn.operand = *(uint64_t*)(buffer + 1);
	insn.operand_length = sizeof(uint64_t);
	return 9;
}

// Disassembles the next code at 'buffer'. Returns number of bytes processed or zero if no instruction has been disassembled.
uint32_t disasm(const uint8_t* buffer, const int32_t remaining, instruction& insn)
{
	// No bytes is no instructions.
	if (remaining < 1) return 0;
	
	// Get next byte and test for encoded opcodes.
	const uint8_t next = *buffer;
	char mnemonics[32] = { 0 };
	uint32_t insn_length = 0;
	if (next == OPCODE_HAS_NEXT)
	{
		// We need to parse the second byte.
		if (remaining < 2) return 0;

		// Read next byte and parse the instruction.
		const uint8_t second_byte = buffer[1];
		switch (second_byte)
		{
		case OPCODE_ARGLIST:
			insn_length = 2;
			strcpy(mnemonics, "arglist");
			insn.category = instruction_category::misc;
			break;
		case OPCODE_CEQ:
			insn_length = 2;
			strcpy(mnemonics, "ceq");
			insn.category = instruction_category::compare;
			break;
		case OPCODE_CGT:
			insn_length = 2;
			strcpy(mnemonics, "cgt");
			insn.category = instruction_category::compare;
			break;
		case OPCODE_CGT_UN:
			insn_length = 2;
			strcpy(mnemonics, "cgt.un");
			insn.category = instruction_category::compare;
			break;
		case OPCODE_CLT:
			insn_length = 2;
			strcpy(mnemonics, "clt");
			insn.category = instruction_category::compare;
			break;
		case OPCODE_CLT_UN:
			insn_length = 2;
			strcpy(mnemonics, "clt.un");
			insn.category = instruction_category::compare;
			break;
		case OPCODE_LOCALLOC:
			insn_length = 2;
			strcpy(mnemonics, "localloc");
			insn.category = instruction_category::misc;
			break;
		case OPCODE_RETHROW:
			insn_length = 2;
			strcpy(mnemonics, "rethrow");
			insn.category = instruction_category::exception;
			break;
		case OPCODE_CPBLK:
			insn_length = 2;
			strcpy(mnemonics, "cpblk");
			insn.category = instruction_category::misc;
			break;
		case OPCODE_LDFTN:
		case OPCODE_LDVIRTFTN:
		case OPCODE_SIZEOF:
		case OPCODE_INITOBJ:
		case OPCODE_CONSTRAINED_:
			insn_length = disasm_token_dual_instruction(second_byte, buffer, remaining, insn, mnemonics);
			break;
		case OPCODE_LDARG:
		case OPCODE_LDARGA:
		case OPCODE_STARG:
		case OPCODE_LDLOC:
		case OPCODE_LDLOCA:
		case OPCODE_STLOC:
			insn_length = disasm_ld_st_instruction(second_byte, buffer, remaining, insn, mnemonics);
			break;
		case OPCODE_ENDFILTER:
			insn_length = 2;
			strcpy(mnemonics, "endfilter");
			insn.category = instruction_category::exception;
			break;
		case OPCODE_INITBLK:
			insn_length = 2;
			strcpy(mnemonics, "initblk");
			insn.category = instruction_category::misc;
			break;
		case OPCODE_UNALIGNED_:
			if (remaining < 3) return 0;
			insn_length = 3;
			strcpy(mnemonics, "unaligned.");
			insn.operand = buffer[2];
			insn.operand_length = sizeof(uint8_t);
			insn.category = instruction_category::prefix;
			break;
		case OPCODE_VOLATILE_:
			insn_length = 2;
			strcpy(mnemonics, "volatile.");
			insn.category = instruction_category::prefix;
			break;
		case OPCODE_REFANYTYPE:
			insn_length = 2;
			strcpy(mnemonics, "refanytype");
			insn.category = instruction_category::misc;
			break;
		case OPCODE_TAIL_:
			insn_length = 2;
			strcpy(mnemonics, "tail.");
			insn.category = instruction_category::prefix;
			break;
		case OPCODE_NO_:
			if (remaining < 3) return 0;
			insn_length = 3;
			strcpy(mnemonics, "no.");
			insn.operand = buffer[2];
			insn.operand_length = sizeof(uint8_t);
			insn.category = instruction_category::prefix;
			break;
		case OPCODE_READONLY_:
			insn_length = 2;
			strcpy(mnemonics, "readonly.");
			insn.category = instruction_category::prefix;
			break;
		}

		insn.num_opcode_bytes = 2;
	}
	else
	{
		// Decode the instruction at the next byte, if any.
		switch (next)
		{
		case INSN_CONV_I1:
			strcpy(mnemonics, "conv.i1");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_I2:
			strcpy(mnemonics, "conv.i2");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_I4:
			strcpy(mnemonics, "conv.i4");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_I8:
			strcpy(mnemonics, "conv.i8");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_R4:
			strcpy(mnemonics, "conv.r4");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_R8:
			strcpy(mnemonics, "conv.r8");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_U1:
			strcpy(mnemonics, "conv.u1");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_U2:
			strcpy(mnemonics, "conv.u2");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_U4:
			strcpy(mnemonics, "conv.u4");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_U8:
			strcpy(mnemonics, "conv.u8");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_I:
			strcpy(mnemonics, "conv.i");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_U:
			strcpy(mnemonics, "conv.u");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_R_UN:
			strcpy(mnemonics, "conv.r.un");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_I1:
			strcpy(mnemonics, "conv.ovf.i1");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_I2:
			strcpy(mnemonics, "conv.ovf.i2");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_I4:
			strcpy(mnemonics, "conv.ovf.i4");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_I8:
			strcpy(mnemonics, "conv.ovf.i8");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_U1:
			strcpy(mnemonics, "conv.ovf.u1");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_U2:
			strcpy(mnemonics, "conv.ovf.u2");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_U4:
			strcpy(mnemonics, "conv.ovf.u4");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_U8:
			strcpy(mnemonics, "conv.ovf.u8");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_I:
			strcpy(mnemonics, "conv.ovf.i");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_U:
			strcpy(mnemonics, "conv.ovf.u");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_I1_UN:
			strcpy(mnemonics, "conv.ovf.i1.un");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_I2_UN:
			strcpy(mnemonics, "conv.ovf.i2.un");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_I4_UN:
			strcpy(mnemonics, "conv.ovf.i4.un");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_I8_UN:
			strcpy(mnemonics, "conv.ovf.i8.un");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_U1_UN:
			strcpy(mnemonics, "conv.ovf.u1.un");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_U2_UN:
			strcpy(mnemonics, "conv.ovf.u2.un");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_U4_UN:
			strcpy(mnemonics, "conv.ovf.u4.un");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_U8_UN:
			strcpy(mnemonics, "conv.ovf.u8.un");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_I_UN:
			strcpy(mnemonics, "conv.ovf.i.un");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_CONV_OVF_U_UN:
			strcpy(mnemonics, "conv.ovf.u.un");
			insn_length = 1;
			insn.category = instruction_category::data_conversion;
			break;
		case INSN_LDC_I4:
			if (remaining < 5) return 0;
			strcpy(mnemonics, "ldc.i4");
			insn.operand = *(uint32_t*)(buffer + 1);
			insn.operand_length = sizeof(uint32_t);
			insn.category = instruction_category::load;
			insn_length = 5;
			break;
		case INSN_LDC_R4:
			if (remaining < 5) return 0;
			strcpy(mnemonics, "ldc.r4");
			insn.operand = *(uint32_t*)(buffer + 1);
			insn.operand_length = sizeof(uint32_t);
			insn.category = instruction_category::load;
			insn_length = 5;
			break;
		case INSN_LDC_I8:
		case INSN_LDC_R8:
			insn_length = disasm_long_long_instruction(next, buffer, remaining, insn, mnemonics);
			break;
		case INSN_LDC_I4_S:
			if (remaining < 2) return 0;
			insn_length = 2;
			insn.operand = buffer[1];
			insn.operand_length = sizeof(uint8_t);
			strcpy(mnemonics, "ldc.i4.s");
			insn.category = instruction_category::load;
			break;
		case INSN_STLOC_S:
			if (remaining < 2) return 0;
			insn_length = 2;
			insn.operand = buffer[1];
			insn.operand_length = sizeof(uint8_t);
			strcpy(mnemonics, "stloc.s");
			insn.category = instruction_category::store;
			break;
		case INSN_LDLOC_S:
			if (remaining < 2) return 0;
			insn_length = 2;
			insn.operand = buffer[1];
			insn.operand_length = sizeof(uint8_t);
			strcpy(mnemonics, "ldloc.s");
			insn.category = instruction_category::load;
			break;
		case INSN_LDC_I4_0:
			strcpy(mnemonics, "ldc.i4.0");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDC_I4_1:
			strcpy(mnemonics, "ldc.i4.1");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDC_I4_2:
			strcpy(mnemonics, "ldc.i4.2");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDC_I4_3:
			strcpy(mnemonics, "ldc.i4.3");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDC_I4_4:
			strcpy(mnemonics, "ldc.i4.4");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDC_I4_5:
			strcpy(mnemonics, "ldc.i4.5");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDC_I4_6:
			strcpy(mnemonics, "ldc.i4.6");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDC_I4_7:
			strcpy(mnemonics, "ldc.i4.7");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDC_I4_8:
			strcpy(mnemonics, "ldc.i4.8");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDC_I4_M1:
			strcpy(mnemonics, "ldc.i4.m1");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_BR:
		case INSN_BEQ:
		case INSN_BGE:
		case INSN_BGE_UN:
		case INSN_BGT:
		case INSN_BGT_UN:
		case INSN_BLE:
		case INSN_BLE_UN:
		case INSN_BLT:
		case INSN_BLT_UN:
		case INSN_BNE_UN:
		case INSN_BRFALSE:
		case INSN_BRTRUE:
		case INSN_LEAVE:
			insn_length = disasm_long_branch_instruction(next, buffer, remaining, insn, mnemonics);
			break;
		case INSN_BR_S:
		case INSN_BEQ_S:
		case INSN_BGE_S:
		case INSN_BGE_UN_S:
		case INSN_BGT_S:
		case INSN_BGT_UN_S:
		case INSN_BLE_S:
		case INSN_BLE_UN_S:
		case INSN_BLT_S:
		case INSN_BLT_UN_S:
		case INSN_BNE_UN_S:
		case INSN_BRFALSE_S:
		case INSN_BRTRUE_S:
		case INSN_LEAVE_S:
			insn_length = disasm_short_branch_instruction(next, buffer, remaining, insn, mnemonics);
			break;
		case INSN_LDNULL:
			insn_length = 1;
			strcpy(mnemonics, "ldnull");
			insn.category = instruction_category::load;
			break;
		case INSN_NOP:
			insn_length = 1;
			strcpy(mnemonics, "nop");
			insn.category = instruction_category::misc;
			break;
		case INSN_BREAK:
			insn_length = 1;
			strcpy(mnemonics, "break");
			insn.category = instruction_category::misc;
			break;
		case INSN_NOT:
			insn_length = 1;
			strcpy(mnemonics, "not");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_OR:
			insn_length = 1;
			strcpy(mnemonics, "or");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_DUP:
			insn_length = 1;
			strcpy(mnemonics, "dup");
			insn.category = instruction_category::misc;
			break;
		case INSN_POP:
			insn_length = 1;
			strcpy(mnemonics, "pop");
			insn.category = instruction_category::misc;
			break;
		case INSN_REM:
			insn_length = 1;
			strcpy(mnemonics, "rem");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_REM_UN:
			insn_length = 1;
			strcpy(mnemonics, "rem.un");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_RET:
			insn_length = 1;
			strcpy(mnemonics, "ret");
			insn.category = instruction_category::branch;
			break;
		case INSN_SHL:
			insn_length = 1;
			strcpy(mnemonics, "shl");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_SHR:
			insn_length = 1;
			strcpy(mnemonics, "shr");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_SHR_UN:
			insn_length = 1;
			strcpy(mnemonics, "shr.un");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_STLOC_0:
			insn_length = 1;
			strcpy(mnemonics, "stloc.0");
			insn.category = instruction_category::store;
			break;
		case INSN_STLOC_1:
			insn_length = 1;
			strcpy(mnemonics, "stloc.1");
			insn.category = instruction_category::store;
			break;
		case INSN_STLOC_2:
			insn_length = 1;
			strcpy(mnemonics, "stloc.2");
			insn.category = instruction_category::store;
			break;
		case INSN_STLOC_3:
			insn_length = 1;
			strcpy(mnemonics, "stloc.3");
			insn.category = instruction_category::store;
			break;
		case INSN_MUL:
			insn_length = 1;
			strcpy(mnemonics, "mul");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_MUL_OVF:
			insn_length = 1;
			strcpy(mnemonics, "mul.ovf");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_MUL_OVF_UN:
			insn_length = 1;
			strcpy(mnemonics, "mul.ovf.un");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_ADD:
			insn_length = 1;
			strcpy(mnemonics, "add");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_AND:
			insn_length = 1;
			strcpy(mnemonics, "and");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_DIV:
			insn_length = 1;
			strcpy(mnemonics, "div");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_DIV_UN:
			insn_length = 1;
			strcpy(mnemonics, "div.un");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_NEG:
			insn_length = 1;
			strcpy(mnemonics, "neg");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_SUB:
			insn_length = 1;
			strcpy(mnemonics, "sub");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_SUB_OVF:
			insn_length = 1;
			strcpy(mnemonics, "sub.ovf");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_SUB_OVF_UN:
			insn_length = 1;
			strcpy(mnemonics, "sub.ovf.un");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_SWITCH:
			insn_length = disasm_switch_instruction(buffer, remaining, insn, mnemonics);
			break;
		case INSN_XOR:
			insn_length = 1;
			strcpy(mnemonics, "xor");
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_CALL:
		case INSN_CALLI:
		case INSN_BOX:
		case INSN_UNBOX:
		case INSN_UNBOX_ANY:
		case INSN_CALLVIRT:
		case INSN_CASTCLASS:
		case INSN_CPOBJ:
		case INSN_ISINST:
		case INSN_LDELEM:
		case INSN_LDELEMA:
		case INSN_LDOBJ:
		case INSN_LDSTR:
		case INSN_NEWARR:
		case INSN_NEWOBJ:
		case INSN_REFANYVAL:
		case INSN_LDTOKEN:
		case INSN_STOBJ:
		case INSN_STFLD:
		case INSN_STSFLD:
		case INSN_LDSFLD:
		case INSN_LDSFLD_A:
		case INSN_STELEM:
		case INSN_MKREFANY:
		case INSN_LDFLD:
		case INSN_LDFLD_A:
		case INSN_JMP:
			insn_length = disasm_token_single_instruction(next, buffer, remaining, insn, mnemonics);
			break;
		case INSN_LDLEN:
			insn_length = 1;
			strcpy(mnemonics, "ldlen");
			insn.category = instruction_category::load;
			break;
		case INSN_STELEM_I1:
			insn_length = 1;
			strcpy(mnemonics, "stelem.i1");
			insn.category = instruction_category::store;
			break;
		case INSN_STELEM_I2:
			insn_length = 1;
			strcpy(mnemonics, "stelem.i2");
			insn.category = instruction_category::store;
			break;
		case INSN_STELEM_I4:
			insn_length = 1;
			strcpy(mnemonics, "stelem.i4");
			insn.category = instruction_category::store;
			break;
		case INSN_STELEM_I8:
			insn_length = 1;
			strcpy(mnemonics, "stelem.i8");
			insn.category = instruction_category::store;
			break;
		case INSN_STELEM_R4:
			insn_length = 1;
			strcpy(mnemonics, "stelem.r4");
			insn.category = instruction_category::store;
			break;
		case INSN_STELEM_R8:
			insn_length = 1;
			strcpy(mnemonics, "stelem.r8");
			insn.category = instruction_category::store;
			break;
		case INSN_STELEM_I:
			insn_length = 1;
			strcpy(mnemonics, "stelem.i");
			insn.category = instruction_category::store;
			break;
		case INSN_STELEM_REF:
			insn_length = 1;
			strcpy(mnemonics, "stelem.ref");
			insn.category = instruction_category::store;
			break;
		case INSN_THROW:
			insn_length = 1;
			strcpy(mnemonics, "throw");
			insn.category = instruction_category::exception;
			break;
		case INSN_LDARG_0:
			insn_length = 1;
			strcpy(mnemonics, "ldarg.0");
			insn.category = instruction_category::load;
			break;
		case INSN_LDARG_1:
			insn_length = 1;
			strcpy(mnemonics, "ldarg.1");
			insn.category = instruction_category::load;
			break;
		case INSN_LDARG_2:
			insn_length = 1;
			strcpy(mnemonics, "ldarg.2");
			insn.category = instruction_category::load;
			break;
		case INSN_LDARG_3:
			insn_length = 1;
			strcpy(mnemonics, "ldarg.3");
			insn.category = instruction_category::load;
			break;
		case INSN_LDELEM_I1:
			insn_length = 1;
			strcpy(mnemonics, "ldelem.i1");
			insn.category = instruction_category::load;
			break;
		case INSN_LDELEM_I2:
			insn_length = 1;
			strcpy(mnemonics, "ldelem.i2");
			insn.category = instruction_category::load;
			break;
		case INSN_LDELEM_I4:
			insn_length = 1;
			strcpy(mnemonics, "ldelem.i4");
			insn.category = instruction_category::load;
			break;
		case INSN_LDELEM_I8_U8:
			insn_length = 1;
			strcpy(mnemonics, "ldelem.i8");
			insn.category = instruction_category::load;
			break;
		case INSN_LDELEM_U1:
			insn_length = 1;
			strcpy(mnemonics, "ldelem.u1");
			insn.category = instruction_category::load;
			break;
		case INSN_LDELEM_U2:
			insn_length = 1;
			strcpy(mnemonics, "ldelem.u2");
			insn.category = instruction_category::load;
			break;
		case INSN_LDELEM_U4:
			insn_length = 1;
			strcpy(mnemonics, "ldelem.u4");
			insn.category = instruction_category::load;
			break;
		case INSN_LDELEM_R4:
			insn_length = 1;
			strcpy(mnemonics, "ldelem.r4");
			insn.category = instruction_category::load;
			break;
		case INSN_LDELEM_R8:
			insn_length = 1;
			strcpy(mnemonics, "ldelem.r8");
			insn.category = instruction_category::load;
			break;
		case INSN_LDELEM_I:
			insn_length = 1;
			strcpy(mnemonics, "ldelem.i");
			insn.category = instruction_category::load;
			break;
		case INSN_LDELEM_REF:
			insn_length = 1;
			strcpy(mnemonics, "ldelem.ref");
			insn.category = instruction_category::load;
			break;
		case INSN_STIND_I1:
		case INSN_STIND_I2:
		case INSN_STIND_I4:
		case INSN_STIND_I8:
		case INSN_STIND_R4:
		case INSN_STIND_R8:
		case INSN_STIND_I:
		case INSN_STIND_REF:
			insn_length = disasm_stind_instruction(buffer, remaining, mnemonics);
			insn.category = instruction_category::store;
			break;
		case INSN_LDLOC_0:
			insn_length = 1;
			strcpy(mnemonics, "ldloc.0");
			insn.category = instruction_category::load;
			break;
		case INSN_LDLOC_1:
			insn_length = 1;
			strcpy(mnemonics, "ldloc.1");
			insn.category = instruction_category::load;
			break;
		case INSN_LDLOC_2:
			insn_length = 1;
			strcpy(mnemonics, "ldloc.2");
			insn.category = instruction_category::load;
			break;
		case INSN_LDLOC_3:
			insn_length = 1;
			strcpy(mnemonics, "ldloc.3");
			insn.category = instruction_category::load;
			break;
		case INSN_LDARG_S:
			if (remaining < 2) return 0;
			insn_length = 2;
			strcpy(mnemonics, "ldarg.s");
			insn.operand = buffer[1];
			insn.operand_length = sizeof(uint8_t);
			insn.category = instruction_category::load;
			break;
		case INSN_STARG_S:
			if (remaining < 2) return 0;
			insn_length = 2;
			strcpy(mnemonics, "starg.s");
			insn.operand = buffer[1];
			insn.operand_length = sizeof(uint8_t);
			insn.category = instruction_category::store;
			break;
		case INSN_LDARGA_S:
			if (remaining < 2) return 0;
			insn_length = 2;
			strcpy(mnemonics, "ldarga.s");
			insn.operand = buffer[1];
			insn.operand_length = sizeof(uint8_t);
			insn.category = instruction_category::load;
			break;
		case INSN_LDLOCA_S:
			if (remaining < 2) return 0;
			insn_length = 2;
			strcpy(mnemonics, "ldloca.s");
			insn.operand = buffer[1];
			insn.operand_length = sizeof(uint8_t);
			insn.category = instruction_category::load;
			break;
		case INSN_ENDFINALLY:
			strcpy(mnemonics, "endfinally");
			insn_length = 1;
			insn.category = instruction_category::exception;
			break;
		case INSN_LDIND_I1:
			strcpy(mnemonics, "ldind.i1");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDIND_I2:
			strcpy(mnemonics, "ldind.i2");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDIND_I4:
			strcpy(mnemonics, "ldind.i4");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDIND_I8:
			strcpy(mnemonics, "ldind.i8");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDIND_U1:
			strcpy(mnemonics, "ldind.u1");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDIND_U2:
			strcpy(mnemonics, "ldind.u2");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDIND_U4:
			strcpy(mnemonics, "ldind.u4");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDIND_R4:
			strcpy(mnemonics, "ldind.r4");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDIND_R8:
			strcpy(mnemonics, "ldind.r8");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDIND_I:
			strcpy(mnemonics, "ldind.i");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_LDIND_REF:
			strcpy(mnemonics, "ldind.ref");
			insn_length = 1;
			insn.category = instruction_category::load;
			break;
		case INSN_CKFINITE:
			strcpy(mnemonics, "ckfinite");
			insn_length = 1;
			insn.category = instruction_category::misc;
			break;
		case INSN_ADD_OVF:
			strcpy(mnemonics, "add.ovf");
			insn_length = 1;
			insn.category = instruction_category::arithmetic;
			break;
		case INSN_ADD_OVF_UN:
			strcpy(mnemonics, "add.ovf.un");
			insn_length = 1;
			insn.category = instruction_category::arithmetic;
			break;
		default: return 0;
		}

		insn.num_opcode_bytes = 1;
	}

	// Still here, so the instruction is valid.
	insn.insn_length = insn_length;
	strncpy(insn.mnemonics, mnemonics, sizeof(insn.mnemonics));

	// Still here, so no error occurred.
	memcpy(insn.opcodes, buffer, insn.num_opcode_bytes);
	return insn_length;
}

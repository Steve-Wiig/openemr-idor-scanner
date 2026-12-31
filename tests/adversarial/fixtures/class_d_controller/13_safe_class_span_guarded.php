<?php
require_once("../../globals.php");

class ORDataObject
{
    public function persist() {}
}

class FormSpanGEntity extends ORDataObject
{
    public $id;
    function __construct($id = null) { $this->id = $id; }
}

class C_FormSpanGController extends Controller
{
    public $form;
    function helper()
    {
        $tpl = "}";
        return $tpl;
    }
    function default_action_process()
    {
        $this->form = new FormSpanGEntity($_POST['id']);
        parent::populate_object($this->form);
        EncounterFormAccess::assertFormBelongsToSessionPatient($_POST['id']);
        $this->form->persist();
    }
}

$c = new C_FormSpanGController();
echo $c->default_action_process();

